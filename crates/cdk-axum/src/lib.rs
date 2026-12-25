//! Axum server for Mint

#![doc = include_str!("../README.md")]

use std::sync::Arc;

use anyhow::Result;
use auth::create_auth_router;
#[cfg(feature = "conditional-tokens")]
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::middleware::from_fn;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use cache::HttpCache;
use cdk::mint::Mint;
use router_handlers::*;
use tracing::Instrument;

mod metrics;

mod auth;
pub mod cache;
mod custom_handlers;
mod custom_router;
#[cfg(feature = "conditional-tokens")]
mod listing_query;
pub mod rate_limit;
mod router_handlers;
mod ws;

/// CDK Mint State
#[derive(Clone)]
#[allow(missing_debug_implementations)]
pub struct MintState {
    mint: Arc<Mint>,
    cache: Arc<cache::HttpCache>,
}

/// Create mint [`Router`] with required endpoints for cashu mint with the default cache
///
/// The `custom_methods` parameter should include all custom payment methods supported
/// by the payment processor, including "bolt11" and "bolt12" if they are supported.
pub async fn create_mint_router(mint: Arc<Mint>, custom_methods: Vec<String>) -> Result<Router> {
    create_mint_router_with_custom_cache(mint, Default::default(), custom_methods, false, None)
        .await
}

async fn cors_middleware(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    let allowed_headers = "*";

    // Handle preflight requests
    if req.method() == axum::http::Method::OPTIONS {
        let mut response = Response::new("".into());
        response.headers_mut().insert(
            "Access-Control-Allow-Origin",
            "*".parse().expect("Valid header value"),
        );
        response.headers_mut().insert(
            "Access-Control-Allow-Methods",
            "GET, POST, OPTIONS".parse().expect("Valid header value"),
        );
        response.headers_mut().insert(
            "Access-Control-Allow-Headers",
            allowed_headers.parse().expect("Valid header value"),
        );
        return response;
    }

    // Call the next handler
    let mut response = next.run(req).await;

    response.headers_mut().insert(
        "Access-Control-Allow-Origin",
        "*".parse().expect("Valid header value"),
    );
    response.headers_mut().insert(
        "Access-Control-Allow-Methods",
        "GET, POST, OPTIONS".parse().expect("Valid header value"),
    );
    response.headers_mut().insert(
        "Access-Control-Allow-Headers",
        allowed_headers.parse().expect("Valid header value"),
    );

    response
}

/// Completes a request when its client goes away.
///
/// The server drops the future of a request when its connection ends. A swap, a
/// redemption or a melt can be between two database transactions then, and its
/// inputs stay pending until the next start of the mint.
async fn complete_middleware(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    tokio::spawn(next.run(req).in_current_span())
        .await
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Create mint [`Router`] with required endpoints for cashu mint with a custom
/// backend for cache
///
/// The `custom_methods` parameter should include all custom payment methods supported
/// by the payment processor, including "bolt11" and "bolt12" if they are supported.
///
/// With a `rate_limiter`, the server must provide `ConnectInfo<SocketAddr>`
/// (`into_make_service_with_connect_info`), because the limiter keys on the peer.
#[allow(unused_mut, unused_variables)]
pub async fn create_mint_router_with_custom_cache(
    mint: Arc<Mint>,
    cache: HttpCache,
    custom_methods: Vec<String>,
    enable_info_page: bool,
    rate_limiter: Option<Arc<rate_limit::RateLimiter>>,
) -> Result<Router> {
    let state = MintState {
        mint,
        cache: Arc::new(cache),
    };

    let v1_router = Router::new()
        .route("/keys", get(get_keys))
        .route("/keysets", get(get_keysets))
        .route("/keys/{keyset_id}", get(get_keyset_pubkeys))
        .route("/swap", post(cache_post_swap))
        .route("/ws", get(ws_handler))
        .route("/checkstate", post(post_check))
        .route("/info", get(get_mint_info))
        .route("/restore", post(post_restore));

    // NUT-CTF conditional token routes
    #[cfg(feature = "conditional-tokens")]
    let v1_router = v1_router
        .route("/conditions", get(get_conditions).post(post_conditions))
        .route("/conditions/{condition_id}", get(get_condition))
        .route("/conditional_keysets", get(get_conditional_keysets))
        .route("/redeem_outcome", post(post_redeem_outcome))
        .merge(
            Router::new()
                .route(
                    "/conditions/{condition_id}/attestation",
                    post(post_condition_attestation),
                )
                // Also caps the engine class, which has no other body cap.
                .layer(DefaultBodyLimit::max(
                    cdk::nuts::nut_ctf::MAX_ATTESTATION_SUBMISSION_BYTES,
                )),
        )
        .merge(
            Router::new()
                .route("/ctf/convert", post(post_ctf_convert))
                .layer(DefaultBodyLimit::max(MAX_CTF_CONVERT_BODY_BYTES)),
        );

    let mut mint_router = Router::new().nest("/v1", v1_router);

    #[cfg(feature = "info-page")]
    if enable_info_page {
        mint_router = mint_router.route("/", get(get_index));
    }

    let mint_router = {
        let auth_router = create_auth_router(state.clone());
        mint_router.nest("/v1", auth_router)
    };

    // Create and merge custom payment method routers
    // This now includes bolt11 and bolt12 if they are in custom_methods
    let mint_router = if !custom_methods.is_empty() {
        // Validate custom method names
        custom_router::validate_custom_method_names(&custom_methods)
            .map_err(|e| anyhow::anyhow!("Invalid custom method names: {}", e))?;

        tracing::info!(
            "Creating routes for {} payment methods: {:?}",
            custom_methods.len(),
            custom_methods
        );

        let custom_router = custom_router::create_custom_routers(state.clone(), custom_methods);
        mint_router.nest("/v1", custom_router)
    } else {
        mint_router
    };

    // Inside the metrics and CORS layers: refusals are counted, and a browser
    // can read them. After routing: the class uses the matched route.
    let mint_router = match rate_limiter {
        Some(limiter) => mint_router.layer(axum::middleware::from_fn_with_state(
            limiter,
            rate_limit::middleware,
        )),
        None => mint_router,
    };

    #[cfg(feature = "prometheus")]
    let mint_router = mint_router.layer(axum::middleware::from_fn_with_state(
        state.clone(),
        metrics::global_metrics_middleware,
    ));
    let mint_router = mint_router
        .layer(from_fn(complete_middleware))
        .layer(from_fn(cors_middleware))
        .with_state(state);

    Ok(mint_router)
}

// A plain cfg(test) lets clippy apply allow-unwrap-in-tests to this module.
#[cfg(test)]
#[cfg(feature = "conditional-tokens")]
mod pagination_tests;

#[cfg(all(test, feature = "conditional-tokens"))]
mod pagination_test_database;

#[cfg(test)]
#[cfg(feature = "conditional-tokens")]
mod dropped_request_tests;
