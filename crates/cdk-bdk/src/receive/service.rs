use std::collections::HashMap;
use std::str::FromStr;

use bdk_wallet::bitcoin::{Address, OutPoint, ScriptBuf};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::rusqlite::Connection;
use bdk_wallet::{KeychainKind, PersistedWallet};
use cdk_common::payment::{DetectedOnchainPayment, Event, PaymentIdentifier, WaitPaymentResponse};
use cdk_common::{Amount, CurrencyUnit, QuoteId};

use crate::error::Error;
use crate::receive::receive_intent::{
    self, state as receive_state, ReceiveIntent, ReceiveIntentAny,
};
use crate::CdkBdk;

type Confirmed = HashMap<ScriptBuf, HashMap<OutPoint, (u64, u32)>>;

/// Shared by all backend clones. No observations are inputs to the receive saga.
#[derive(Default)]
pub(crate) struct Detections {
    confirmed: Option<Confirmed>,
    #[cfg(feature = "bitcoin-rpc")]
    pub(crate) scripts: std::collections::HashSet<ScriptBuf>,
    #[cfg(feature = "bitcoin-rpc")]
    pub(crate) pending: HashMap<OutPoint, (bdk_wallet::bitcoin::TxOut, u64)>,
    #[cfg(feature = "bitcoin-rpc")]
    pub(crate) sequence: u64,
}

impl Detections {
    #[cfg(feature = "bitcoin-rpc")]
    pub(crate) fn is_confirmed(&self, script: &ScriptBuf, point: &OutPoint) -> bool {
        self.confirmed
            .as_ref()
            .and_then(|map| map.get(script))
            .is_some_and(|outputs| outputs.contains_key(point))
    }

    fn payments(
        &self,
        script: &ScriptBuf,
        backend: &CdkBdk,
    ) -> Option<Vec<DetectedOnchainPayment>> {
        let confirmed = self.confirmed.as_ref()?.get(script);
        let payment = |point: &OutPoint, sats, confirmations| DetectedOnchainPayment {
            outpoint: point.to_string(),
            amount: Amount::new(sats, CurrencyUnit::Sat),
            confirmations,
            eligible: !backend.should_ignore_receive_amount(sats),
        };
        let mut outputs: Vec<_> = confirmed
            .into_iter()
            .flatten()
            .map(|(point, &(sats, depth))| payment(point, sats, depth))
            .collect();
        #[cfg(feature = "bitcoin-rpc")]
        for (point, (output, _)) in &self.pending {
            if &output.script_pubkey == script && !self.is_confirmed(script, point) {
                outputs.push(payment(point, output.value.to_sat(), 0));
            }
        }
        // Keep recent observations visible even on long-lived addresses.
        outputs.sort_unstable_by(|a, b| {
            a.confirmations
                .cmp(&b.confirmations)
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });
        outputs.truncate(50);
        Some(outputs)
    }
}

impl CdkBdk {
    #[cfg(feature = "bitcoin-rpc")]
    pub(crate) fn tracks_mempool(&self) -> bool {
        matches!(&self.chain_source, crate::ChainSource::BitcoinRpc(config) if config.zmq_rawtx.is_some())
    }

    pub(crate) async fn detected_outputs(
        &self,
        id: &PaymentIdentifier,
        request: &str,
    ) -> Result<Option<Vec<DetectedOnchainPayment>>, Error> {
        let PaymentIdentifier::QuoteId(id) = id else {
            return Ok(None);
        };
        if self
            .storage
            .get_quote_id_by_receive_address(request)
            .await?
            .as_deref()
            != Some(&id.to_string())
        {
            return Ok(None);
        }
        let script = Address::from_str(request)
            .and_then(|address| address.require_network(self.network))
            .map_err(|err| Error::Wallet(err.to_string()))?
            .script_pubkey();
        Ok(self.detections.lock().await.payments(&script, self))
    }

    pub(crate) async fn finalize_receive_intent_and_emit(
        &self,
        intent: ReceiveIntent<receive_state::Detected>,
    ) -> Result<(), Error> {
        let intent_id = intent.intent_id;
        let payment_amount = Amount::new(intent.state.amount_sat, CurrencyUnit::Sat);
        let quote_id = QuoteId::from_str(&intent.state.quote_id)
            .map_err(|_| Error::Wallet("Invalid QuoteId".to_string()))?;
        let outpoint = intent.state.outpoint.clone();

        intent.finalize(&self.storage).await.map_err(|e| {
            tracing::error!("Failed to finalize receive intent {}: {}", intent_id, e);
            e
        })?;

        let response = WaitPaymentResponse {
            payment_identifier: PaymentIdentifier::QuoteId(quote_id),
            payment_amount,
            payment_id: outpoint,
        };

        if let Err(err) = self.payment_sender.send(Event::PaymentReceived(response)) {
            tracing::error!(
                "Could not send payment received event for receive intent {}: {}",
                intent_id,
                err
            );
        }

        Ok(())
    }

    pub(crate) fn confirmed_receive_intents_from_record(
        &self,
        persisted_intents: &[receive_intent::record::ReceiveIntentRecord],
        wallet: &PersistedWallet<Connection>,
    ) -> Vec<ReceiveIntent<receive_state::Detected>> {
        persisted_intents
            .iter()
            .filter_map(|persisted| {
                let ReceiveIntentAny::Detected(intent) = receive_intent::from_record(persisted);
                if self.txid_has_required_confirmations(
                    wallet,
                    &intent.state.txid,
                    "receive_intent",
                    &intent.intent_id.to_string(),
                ) {
                    Some(intent)
                } else {
                    None
                }
            })
            .collect()
    }

    pub(crate) async fn scan_for_new_payments(&self) -> Result<(), Error> {
        let tracked_addresses = self.storage.get_tracked_receive_addresses().await?;
        tracing::debug!(
            tracked_address_count = tracked_addresses.len(),
            "Scanning wallet for tracked onchain receive addresses"
        );
        if tracked_addresses.is_empty() {
            self.detections.lock().await.confirmed = Some(HashMap::new());
            tracing::debug!("No tracked receive addresses found, skipping wallet output scan");
            return Ok(());
        }

        let address_set: std::collections::HashSet<String> =
            tracked_addresses.into_iter().collect();

        let wallet_with_db = self.wallet_with_db.lock().await;
        tracing::debug!(
            wallet_balance = ?wallet_with_db.wallet.balance(),
            checkpoint_height = wallet_with_db.wallet.latest_checkpoint().height(),
            "Inspecting wallet outputs for tracked receive payments"
        );

        let tip = wallet_with_db.wallet.latest_checkpoint().height();
        let mut confirmed = Confirmed::new();
        let utxos: Vec<_> = wallet_with_db
            .wallet
            .list_output()
            .filter_map(|o| {
                let derived_address =
                    Address::from_script(o.txout.script_pubkey.as_script(), self.network)
                        .ok()
                        .map(|address| address.to_string());

                if o.keychain != KeychainKind::External {
                    return None;
                }

                let ChainPosition::Confirmed { anchor, .. } = &o.chain_position else {
                    return None;
                };

                derived_address
                    .filter(|address| address_set.contains(address))
                    .map(|address| {
                        let depth = tip
                            .checked_sub(anchor.block_id.height)
                            .map_or(0, |blocks| blocks.saturating_add(1));
                        confirmed
                            .entry(o.txout.script_pubkey.clone())
                            .or_default()
                            .insert(o.outpoint, (o.txout.value.to_sat(), depth));
                        (
                            address,
                            o.outpoint.txid.to_string(),
                            o.outpoint.to_string(),
                            o.txout.value.to_sat(),
                            anchor.block_id.height,
                        )
                    })
            })
            .collect();

        drop(wallet_with_db);

        {
            let mut detections = self.detections.lock().await;
            #[cfg(feature = "bitcoin-rpc")]
            if self.tracks_mempool() {
                // Reservations are permanent. Load existing ones at startup and
                // catch up if another instance has registered more addresses.
                if detections.scripts.len() < address_set.len() {
                    detections
                        .scripts
                        .extend(address_set.iter().filter_map(|address| {
                            Address::from_str(address)
                                .ok()?
                                .require_network(self.network)
                                .ok()
                                .map(|a| a.script_pubkey())
                        }));
                }
                detections.pending.retain(|point, (output, _)| {
                    !confirmed
                        .get(&output.script_pubkey)
                        .is_some_and(|outputs| outputs.contains_key(point))
                });
                // Core may reannounce disconnected transactions before this scan,
                // while they still appear confirmed. Let cleanup verify membership.
                if let Some(previous) = detections.confirmed.take() {
                    for (script, outputs) in previous {
                        for (point, (sats, _)) in outputs {
                            if !confirmed
                                .get(&script)
                                .is_some_and(|map| map.contains_key(&point))
                            {
                                detections.insert_pending(
                                    point,
                                    bdk_wallet::bitcoin::TxOut {
                                        value: bdk_wallet::bitcoin::Amount::from_sat(sats),
                                        script_pubkey: script.clone(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
            detections.confirmed = Some(confirmed);
        }

        for (address, txid, outpoint, amount_sat, block_height) in utxos {
            if self.should_ignore_receive_amount(amount_sat) {
                tracing::trace!(
                    address,
                    txid,
                    outpoint,
                    amount_sat,
                    min_receive_amount_sat = self.min_receive_amount_sat,
                    "Ignoring tracked receive UTXO below configured minimum amount"
                );
                continue;
            }

            match ReceiveIntent::new(
                &self.storage,
                address,
                txid,
                outpoint.clone(),
                amount_sat,
                block_height,
            )
            .await
            {
                Ok(Some(intent)) => {
                    tracing::debug!(
                        address = %intent.state.address,
                        txid = %intent.state.txid,
                        amount_sat = intent.state.amount_sat,
                        "Created receive intent {} for outpoint {} during wallet scan",
                        intent.intent_id,
                        outpoint
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::error!(
                        "Failed to create receive intent for outpoint {} during wallet scan: {}",
                        outpoint,
                        err
                    );
                }
            }
        }

        Ok(())
    }

    pub(crate) async fn finalize_receive_intents(
        &self,
        intents: Vec<ReceiveIntent<receive_state::Detected>>,
    ) -> Result<(), Error> {
        for intent in intents {
            self.finalize_receive_intent_and_emit(intent).await?;
        }

        Ok(())
    }

    pub(crate) async fn check_receive_saga_confirmations(&self) -> Result<(), Error> {
        let all_persisted = self.storage.get_all_receive_intents().await?;

        if all_persisted.is_empty() {
            return Ok(());
        }

        let wallet_with_db = self.wallet_with_db.lock().await;
        let to_finalize =
            self.confirmed_receive_intents_from_record(&all_persisted, &wallet_with_db.wallet);

        drop(wallet_with_db);

        self.finalize_receive_intents(to_finalize).await
    }
}
