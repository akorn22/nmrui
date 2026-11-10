//! NetworkManager secret agent: registration and the request/reply glue.
//!
//! nmru registers one long-lived agent while it runs. Requests that belong to
//! nmru's own connection attempt are forwarded to the UI, which prompts for the
//! Wi-Fi password; everything else is answered `NoSecrets` so NetworkManager
//! can ask another agent.
//!
//! The glue is deliberately small: [`decide`] is a pure function that says
//! whether a request is ours, and the async loop only shuttles responders
//! between NetworkManager and the UI.

use std::collections::HashMap;

use futures::{StreamExt, channel::mpsc as fmpsc};
use nmrs::agent::{
    CancelReason, SecretAgent, SecretAgentFlags, SecretAgentHandle, SecretRequest, SecretResponder,
    SecretSetting,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::action::{AgentReply, BackendEvent, SecretAnswer, SecretRequestId};

/// Identifier passed to NetworkManager. Must follow D-Bus bus-name rules and
/// must not contain `:`.
const IDENTIFIER: &str = "dev.nmru.secret_agent";

/// What the glue does with one incoming request.
#[derive(Debug, PartialEq, Eq)]
pub enum RequestDecision {
    /// Ask the user; the responder is kept pending in the glue.
    Forward { connection: Uuid, ssid: String },
    /// Answer NetworkManager `NoSecrets` immediately.
    NoSecrets,
}

/// Decide whether a request belongs to nmru's own attempt.
///
/// Only an interactive Wi-Fi PSK request whose connection UUID parses is
/// forwarded. Everything else — VPN, 802.1X, autoconnect, other apps — is
/// answered `NoSecrets` so NetworkManager can try another agent. Pure so it
/// can be tested without D-Bus.
#[must_use]
pub fn decide(
    flags: SecretAgentFlags,
    setting: &SecretSetting,
    connection_uuid: &str,
) -> RequestDecision {
    if !flags.contains(SecretAgentFlags::ALLOW_INTERACTION) {
        return RequestDecision::NoSecrets;
    }
    let SecretSetting::WifiPsk { ssid } = setting else {
        return RequestDecision::NoSecrets;
    };
    let Ok(connection) = Uuid::parse_str(connection_uuid) else {
        return RequestDecision::NoSecrets;
    };
    RequestDecision::Forward {
        connection,
        ssid: ssid.clone(),
    }
}

/// A pending request, kept until the UI answers it or NetworkManager cancels.
struct Pending {
    responder: SecretResponder,
    connection_path: String,
}

/// Register the agent and spawn its glue task.
///
/// Returns `None` on success. On failure it logs a warning and returns the
/// human-readable error, so the caller can show one toast and continue without
/// an agent. The reply receiver is dropped on failure, so the worker's
/// forwarded replies are simply discarded.
pub async fn start(
    event_tx: mpsc::Sender<BackendEvent>,
    reply_rx: mpsc::Receiver<AgentReply>,
) -> Option<String> {
    let (handle, requests) = match SecretAgent::builder()
        .with_identifier(IDENTIFIER)
        .register()
        .await
    {
        Ok(registered) => registered,
        Err(error) => {
            tracing::warn!(%error, "cannot register as secret agent");
            return Some(error.to_string());
        }
    };
    tracing::info!("registered secret agent '{IDENTIFIER}'");
    tokio::spawn(run(handle, requests, reply_rx, event_tx));
    None
}

/// The glue loop: NetworkManager requests in, UI replies out.
async fn run(
    mut handle: SecretAgentHandle,
    mut requests: fmpsc::Receiver<SecretRequest>,
    mut replies: mpsc::Receiver<AgentReply>,
    event_tx: mpsc::Sender<BackendEvent>,
) {
    let mut pending: HashMap<SecretRequestId, Pending> = HashMap::new();
    let mut next_id: u64 = 0;

    loop {
        // Store events are informational (nmru persists nothing) but must be
        // drained so the unbounded channel cannot grow.
        while handle.store_events().try_recv().is_ok() {}

        tokio::select! {
            request = requests.next() => {
                let Some(request) = request else { break };
                handle_request(request, &event_tx, &mut pending, &mut next_id).await;
            }
            reason = handle.cancellations().next() => {
                let Some(reason) = reason else { break };
                cancel_pending(&reason, &event_tx, &mut pending).await;
            }
            reply = replies.recv() => {
                let Some((request, answer)) = reply else { break };
                respond(request, answer, &mut pending).await;
            }
        }
    }
}

async fn handle_request(
    request: SecretRequest,
    event_tx: &mpsc::Sender<BackendEvent>,
    pending: &mut HashMap<SecretRequestId, Pending>,
    next_id: &mut u64,
) {
    match decide(request.flags, &request.setting, &request.connection_uuid) {
        RequestDecision::NoSecrets => {
            if let Err(error) = request.responder.no_secrets().await {
                tracing::debug!(%error, "cannot refuse secret request");
            }
        }
        RequestDecision::Forward { connection, ssid } => {
            let id = SecretRequestId::new(*next_id);
            *next_id = next_id.wrapping_add(1);
            pending.insert(
                id,
                Pending {
                    responder: request.responder,
                    connection_path: request.connection_path.to_string(),
                },
            );
            let event = BackendEvent::SecretRequested {
                request: id,
                connection,
                ssid,
            };
            if event_tx.send(event).await.is_err() {
                // The UI is gone; release the responder so NetworkManager is
                // not left waiting for a prompt that can never be answered.
                if let Some(pending) = pending.remove(&id) {
                    let _ = pending.responder.no_secrets().await;
                }
            }
        }
    }
}

async fn cancel_pending(
    reason: &CancelReason,
    event_tx: &mpsc::Sender<BackendEvent>,
    pending: &mut HashMap<SecretRequestId, Pending>,
) {
    let path = reason.connection_path.as_str();
    let cancelled = pending
        .iter()
        .filter(|(_, request)| request.connection_path == path)
        .map(|(id, _)| *id)
        .collect::<Vec<_>>();
    for request in cancelled {
        pending.remove(&request);
        let event = BackendEvent::SecretRequestCancelled { request };
        if event_tx.send(event).await.is_err() {
            tracing::debug!(request = request.get(), "cannot deliver cancellation");
        }
    }
}

async fn respond(
    request: SecretRequestId,
    answer: SecretAnswer,
    pending: &mut HashMap<SecretRequestId, Pending>,
) {
    let Some(pending) = pending.remove(&request) else {
        tracing::debug!(
            request = request.get(),
            "ignoring reply for an unknown or expired secret request"
        );
        return;
    };
    // Never log the secret itself.
    let result = match answer {
        SecretAnswer::Psk(secret) => pending.responder.wifi_psk(secret.expose()).await,
        SecretAnswer::Cancel => pending.responder.cancel().await,
        SecretAnswer::NoSecrets => pending.responder.no_secrets().await,
    };
    if let Err(error) = result {
        tracing::debug!(request = request.get(), %error, "cannot answer secret request");
    }
}

#[cfg(test)]
mod tests {
    use super::{RequestDecision, decide};
    use nmrs::agent::{SecretAgentFlags, SecretSetting};
    use uuid::Uuid;

    const UUID: &str = "11111111-1111-1111-1111-111111111111";

    fn wifi() -> SecretSetting {
        SecretSetting::WifiPsk {
            ssid: "home-5G".into(),
        }
    }

    #[test]
    fn interactive_wifi_psk_is_forwarded() {
        let decision = decide(
            SecretAgentFlags::ALLOW_INTERACTION | SecretAgentFlags::USER_REQUESTED,
            &wifi(),
            UUID,
        );
        assert_eq!(
            decision,
            RequestDecision::Forward {
                connection: Uuid::parse_str(UUID).unwrap(),
                ssid: "home-5G".into(),
            }
        );
    }

    #[test]
    fn requests_without_interaction_are_refused() {
        assert_eq!(
            decide(SecretAgentFlags::REQUEST_NEW, &wifi(), UUID),
            RequestDecision::NoSecrets
        );
    }

    #[test]
    fn non_wifi_settings_are_refused() {
        assert_eq!(
            decide(
                SecretAgentFlags::ALLOW_INTERACTION,
                &SecretSetting::Vpn {
                    service_type: "org.freedesktop.NetworkManager.openvpn".into(),
                    user_name: None,
                },
                UUID,
            ),
            RequestDecision::NoSecrets
        );
        assert_eq!(
            decide(
                SecretAgentFlags::ALLOW_INTERACTION,
                &SecretSetting::WifiEap {
                    identity: None,
                    method: None,
                },
                UUID,
            ),
            RequestDecision::NoSecrets
        );
        assert_eq!(
            decide(
                SecretAgentFlags::ALLOW_INTERACTION,
                &SecretSetting::Gsm,
                UUID,
            ),
            RequestDecision::NoSecrets
        );
    }

    #[test]
    fn unparseable_connection_uuid_is_refused() {
        assert_eq!(
            decide(SecretAgentFlags::ALLOW_INTERACTION, &wifi(), "not-a-uuid"),
            RequestDecision::NoSecrets
        );
        assert_eq!(
            decide(SecretAgentFlags::ALLOW_INTERACTION, &wifi(), ""),
            RequestDecision::NoSecrets
        );
    }
}
