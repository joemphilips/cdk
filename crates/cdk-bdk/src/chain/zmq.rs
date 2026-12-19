use std::sync::Arc;
use std::time::Duration;

use bdk_wallet::bitcoin::{consensus, OutPoint, Transaction};
use futures::StreamExt;
use tokio::sync::{Mutex, Notify};
use zeromq::{Socket, SocketEvent, SocketRecv, SubSocket};

use crate::receive::service::Detections;

const MAX_PENDING: usize = 1_000;
const MAX_PER_SCRIPT: usize = 20;

impl Detections {
    pub(crate) fn observe(&mut self, transaction: &Transaction) {
        let mut txid = None;
        for (index, output) in transaction.output.iter().enumerate() {
            let script = &output.script_pubkey;
            if !self.scripts.contains(script) {
                continue;
            }
            let point = OutPoint::new(
                *txid.get_or_insert_with(|| transaction.compute_txid()),
                index as u32,
            );
            if self.is_confirmed(script, &point) || self.pending.contains_key(&point) {
                continue;
            }

            self.insert_pending(point, output.clone());
        }
    }

    pub(crate) fn insert_pending(&mut self, point: OutPoint, output: bdk_wallet::bitcoin::TxOut) {
        let script = &output.script_pubkey;
        let matching = self
            .pending
            .iter()
            .filter(|(_, (txout, _))| &txout.script_pubkey == script);
        let oldest = if matching.clone().count() >= MAX_PER_SCRIPT {
            matching.min_by_key(|(_, (_, seen))| *seen)
        } else if self.pending.len() >= MAX_PENDING {
            self.pending.iter().min_by_key(|(_, (_, seen))| *seen)
        } else {
            None
        };
        if let Some((&old, _)) = oldest {
            self.pending.remove(&old);
        }
        self.sequence += 1;
        self.pending.insert(point, (output, self.sequence));
    }
}

pub(super) fn retry_delay(backoff: &mut u64, warn: impl FnOnce()) -> Duration {
    if *backoff == 0 {
        warn();
    }
    *backoff = (*backoff * 2).clamp(1, 60);
    Duration::from_secs(*backoff)
}

pub(super) async fn subscribe(
    endpoint: String,
    topic: &'static str,
    detections: Arc<Mutex<Detections>>,
    wake: Arc<Notify>,
) {
    listen(topic, detections, wake, || async {
        let mut socket = SubSocket::new();
        let monitor = socket.monitor();
        socket.connect(&endpoint).await.ok()?;
        socket.subscribe(topic).await.ok()?;
        Some((socket, monitor))
    })
    .await;
}

// Dropping the socket stops the library's reconnect task. Only this loop retries.
async fn listen<F>(
    topic: &'static str,
    detections: Arc<Mutex<Detections>>,
    wake: Arc<Notify>,
    mut connect: impl FnMut() -> F,
) where
    F: std::future::Future<
        Output = Option<(SubSocket, futures::channel::mpsc::Receiver<SocketEvent>)>,
    >,
{
    let mut backoff = 0;
    loop {
        if let Some((mut socket, mut monitor)) = connect().await {
            backoff = 0;
            loop {
                let message = tokio::select! {
                    event = monitor.next() => match event {
                        Some(SocketEvent::Disconnected(_)) | None => break,
                        _ => continue,
                    },
                    result = socket.recv() => match result {
                        Ok(message) => message,
                        Err(_) => break,
                    },
                };
                handle_message(topic, &message, &detections, &wake).await;
            }
        }
        let delay = retry_delay(&mut backoff, || {
            tracing::warn!(
                topic,
                "Bitcoin ZMQ unavailable, retrying while RPC polling continues"
            );
        });
        tokio::time::sleep(delay).await;
    }
}

pub(super) async fn handle_message(
    topic: &str,
    message: &zeromq::ZmqMessage,
    detections: &Mutex<Detections>,
    wake: &Notify,
) {
    if message.get(0).map(|frame| frame.as_ref()) != Some(topic.as_bytes()) {
        return;
    }
    let Some(body) = message.get(1) else { return };
    match topic {
        "hashblock" if body.len() == 32 => wake.notify_one(),
        "rawtx" => {
            if let Ok(tx) = consensus::deserialize::<Transaction>(body) {
                detections.lock().await.observe(&tx);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::{constants::genesis_block, Network, ScriptBuf};
    use zeromq::ZmqMessage;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn disconnect_retries_with_one_warning_per_outage() {
        let mut warnings = 0;
        let mut backoff = 0;
        for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
            assert_eq!(
                retry_delay(&mut backoff, || warnings += 1).as_secs(),
                seconds
            );
        }
        assert_eq!(warnings, 1);

        let (mut tx, rx) = futures::channel::mpsc::channel(1);
        tx.try_send(SocketEvent::Disconnected(Default::default()))
            .unwrap();
        let mut connection = Some((SubSocket::new(), rx));
        let (attempt, mut attempts) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(listen(
            "rawtx",
            Default::default(),
            Default::default(),
            move || {
                attempt.send(tokio::time::Instant::now()).unwrap();
                std::future::ready(connection.take())
            },
        ));
        let start = tokio::time::Instant::now();
        for seconds in [0, 1, 3, 7] {
            let at = tokio::time::timeout(Duration::from_secs(10), attempts.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(at.duration_since(start).as_secs(), seconds);
        }
        task.abort();
    }

    #[tokio::test]
    async fn core_frames_match_only_registered_scripts_and_bound_pending_outputs() {
        let wake = Notify::new();
        let mut state = Detections::default();
        let mut tx = genesis_block(Network::Regtest).txdata.remove(0);
        let unrelated = tx.output[0].clone();
        state.observe(&tx);
        assert!(state.pending.is_empty());
        for index in 0..=50 {
            let script = ScriptBuf::from_bytes(vec![index]);
            state.scripts.insert(script.clone());
            let mut output = unrelated.clone();
            output.script_pubkey = script;
            tx.output.extend(vec![output; MAX_PER_SCRIPT + 1]);
        }
        let txid = tx.compute_txid();
        let detections = Mutex::new(state);
        let mut raw = ZmqMessage::from("rawtx");
        raw.push_back(consensus::serialize(&tx).into());
        raw.push_back(vec![0; 4].into());
        handle_message("rawtx", &raw, &detections, &wake).await;
        let pending = &detections.lock().await.pending;
        assert_eq!(pending.len(), MAX_PENDING);
        assert!(pending.values().all(|(out, _)| out != &unrelated));
        assert!(pending
            .values()
            .all(|(out, _)| out.script_pubkey.as_bytes() != [0]));
        assert!(!pending.contains_key(&OutPoint::new(txid, 22)));
        assert!(pending.contains_key(&OutPoint::new(txid, 23)));

        let mut block = ZmqMessage::from("hashblock");
        block.push_back(vec![0; 32].into());
        block.push_back(vec![1; 4].into());
        handle_message("hashblock", &block, &detections, &wake).await;
        tokio::time::timeout(Duration::from_secs(1), wake.notified())
            .await
            .unwrap();
    }
}
