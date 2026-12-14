//! Accounting of conditional and nested tokens (NUT-CTF-split-merge): the
//! liabilities figure, and the refusal of NUT-04 issuance into conditional
//! keysets.

use cdk_common::nuts::Proofs;

use super::nested_tests::{nested_fixture, nested_test_mint};
use super::*;

/// Record `amount` of `keyset_id` as issued, as a signed output does.
async fn issue(mint: &Mint, keyset_id: Id, amount: u64) {
    let mut tx = mint.localstore().begin_transaction().await.unwrap();
    tx.add_blind_signatures(
        &[SecretKey::generate().public_key()],
        &[cdk_common::BlindSignature {
            amount: Amount::from(amount),
            keyset_id,
            c: SecretKey::generate().public_key(),
            dleq: None,
        }],
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// A NUT-04 quote of `amount` in `unit` that the fake backend has paid.
async fn paid_quote(mint: &Mint, amount: u64, unit: CurrencyUnit) -> String {
    let request = cdk_common::MintQuoteBolt11Request {
        amount: Amount::from(amount),
        unit,
        description: None,
        pubkey: None,
    };
    let quote: cdk_common::MintQuoteBolt11Response<_> =
        mint.get_mint_quote(request.into()).await.unwrap().into();
    let id = cdk_common::QuoteId::from_str(&quote.quote).unwrap();
    while mint.check_mint_quote(&id).await.unwrap().state()
        != Some(cdk_common::MintQuoteState::Paid)
    {
        sleep(Duration::from_millis(200)).await;
    }
    quote.quote
}

/// Mint `amount` into `keyset` with `quote`, and unblind the signatures.
async fn mint_into(mint: &Mint, quote: &str, keyset: Id, amount: u64) -> Result<Proofs, Error> {
    let (outputs, premint) = create_premint(mint, keyset, Amount::from(amount));
    let request = cdk_common::MintRequest {
        quote: quote.to_string(),
        outputs,
        signature: None,
    };
    let response = mint
        .process_mint_request(crate::mint::MintInput::Single(request.try_into().unwrap()))
        .await?;
    let keys = mint.keyset_pubkeys(&keyset).unwrap().keysets[0]
        .keys
        .clone();
    Ok(construct_proofs(response.signatures, premint.rs(), premint.secrets(), &keys).unwrap())
}

#[tokio::test]
async fn liabilities_count_a_nested_keyset_as_its_first_component() {
    let mint = nested_test_mint().await;
    let mut fixture = nested_fixture(&mint).await;
    // The first component of the nested keyset YES∧YES has the lower condition ID.
    fixture.conditions.sort_by(|a, b| a.0.cmp(&b.0));
    let [(_, first), (second_id, second)] = &fixture.conditions;
    for (keyset, amount) in [
        (first["YES"], 100),
        (first["NO"], 40),
        (second["YES"], 30),
        (second["NO"], 70),
        (fixture.nested, 50),
    ] {
        issue(&mint, keyset, amount).await;
    }

    // The payout of each joint outcome (first, second), by hand:
    //   (YES, YES) = 100 + 30 + 50 = 180
    //   (YES, NO)  = 100 + 70      = 170
    //   (NO, YES)  =  40 + 30      =  70
    //   (NO, NO)   =  40 + 70      = 110
    const LARGEST_PAYOUT: u64 = 180;
    // After NO wins the second condition: max(170, 110).
    const LARGEST_PAYOUT_AFTER_NO: u64 = 170;

    // The nested tokens count as YES tokens of the first condition:
    // max(100 + 50, 40) + max(30, 70) = 220.
    let figure = mint.liabilities().await.unwrap().totals;
    assert_eq!(figure, HashMap::from([(CurrencyUnit::Sat, 220)]));
    assert!(figure[&CurrencyUnit::Sat] >= LARGEST_PAYOUT);

    // NO wins the second condition: the nested tokens pay nothing, but the
    // figure still counts them: max(150, 40) + 70 = 220.
    let no = create_oracle_witness(&create_test_oracle(), "NO");
    attest(&mint, second_id, &no).await;
    let figure = mint.liabilities().await.unwrap().totals;
    assert_eq!(figure, HashMap::from([(CurrencyUnit::Sat, 220)]));
    assert!(figure[&CurrencyUnit::Sat] >= LARGEST_PAYOUT_AFTER_NO);
}

/// A paid quote buys collateral only. NUT-04 refuses an output in a root or a
/// nested keyset, in the unit of the quote or in another unit, and the quote
/// stays unissued.
#[tokio::test]
async fn nut04_refuses_root_and_nested_keysets() {
    let db = Arc::new(cdk_sqlite::mint::memory::empty().await.unwrap());
    let units = [(CurrencyUnit::Sat, 1), (CurrencyUnit::Msat, 1)];
    let mint = build_test_mint_with_units(db, &[53; 32], &units)
        .await
        .unwrap();
    let fixture = nested_fixture(&mint).await;
    let sat_root = fixture.conditions[0].1["YES"];
    let (_, msat) =
        register_test_condition_with_collateral(&mint, &["YES", "NO"], CurrencyUnit::Msat).await;
    let sat_quote = paid_quote(&mint, 16, CurrencyUnit::Sat).await;
    let msat_quote = paid_quote(&mint, 16, CurrencyUnit::Msat).await;
    let conditional = [sat_root, fixture.nested, msat["YES"]];

    for quote in [&sat_quote, &msat_quote] {
        for keyset in conditional {
            let error = mint_into(&mint, quote, keyset, 16).await.unwrap_err();
            assert!(
                matches!(error, Error::OutputsMustUseRegularKeyset),
                "{keyset}: {error:?}"
            );
        }
    }
    // One nested output beside regular outputs of the same unit.
    let regular = get_regular_keyset_id_for_unit(&mint, &CurrencyUnit::Sat);
    let mut outputs = create_premint(&mint, regular, Amount::from(8)).0;
    outputs.extend(create_premint(&mint, fixture.nested, Amount::from(8)).0);
    let request = cdk_common::MintRequest {
        quote: sat_quote.clone(),
        outputs,
        signature: None,
    };
    let error = mint
        .process_mint_request(crate::mint::MintInput::Single(request.try_into().unwrap()))
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::OutputsMustUseRegularKeyset),
        "{error:?}"
    );

    // The refusals issued nothing: no conditional keyset has an issued
    // amount, and each quote still issues collateral in its own unit.
    let totals = mint.localstore().get_total_issued().await.unwrap();
    for keyset in conditional {
        assert_eq!(
            totals.get(&keyset).copied().unwrap_or_default(),
            Amount::ZERO
        );
    }
    for (quote, unit) in [
        (&sat_quote, CurrencyUnit::Sat),
        (&msat_quote, CurrencyUnit::Msat),
    ] {
        let regular = get_regular_keyset_id_for_unit(&mint, &unit);
        let proofs = mint_into(&mint, quote, regular, 16).await.unwrap();
        assert_eq!(proofs.total_amount().unwrap(), Amount::from(16));
    }
}
