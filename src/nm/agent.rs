//! NetworkManager secret agent: registration and the request/reply glue.
//!
//! nmrui registers one long-lived agent while it runs. Requests that belong to
//! nmrui's own connection attempt are forwarded to the UI, which prompts for the
//! requested secret (a Wi-Fi password or one VPN secret); everything else is
//! answered `NoSecrets` so NetworkManager can ask another agent.
//!
//! Before prompting, a Wi-Fi PSK request is answered from the user's wallet when
//! possible, mirroring nm-applet's behaviour for autoconnect. A password typed
//! at the prompt is saved to the wallet once NetworkManager reports the
//! activation succeeded (`SaveSecrets`). VPN requests skip the wallet entirely.
//!
//! The glue is deliberately small: [`decide`] is a pure function that says
//! whether a request is ours, and the async loop only shuttles responders
//! between NetworkManager, the wallet and the UI.

use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use futures::{StreamExt, channel::mpsc as fmpsc};
use nmrs::agent::{
    AgentError, CancelReason, SecretAgent, SecretAgentFlags, SecretAgentHandle, SecretRequest,
    SecretResponder, SecretSetting, SecretStoreEvent,
};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::action::{AgentReply, BackendEvent, Secret, SecretAnswer, SecretKind, SecretRequestId};
use crate::nm::secrets::{SecretStore, StoreError};

/// Identifier passed to NetworkManager. Must follow D-Bus bus-name rules and
/// must not contain `:`.
const IDENTIFIER: &str = "dev.nmrui.secret_agent";

/// How long a remembered password waits for NetworkManager's `SaveSecrets`
/// before it is discarded.
const PENDING_SAVE_TTL: Duration = Duration::from_secs(180);

/// A wallet lookup that takes longer than this is treated as a miss.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// What the glue does with one incoming request.
#[derive(Debug, PartialEq, Eq)]
pub enum RequestDecision {
    /// Ask the user; the responder is kept pending in the glue.
    Forward { connection: Uuid, kind: SecretKind },
    /// Answer NetworkManager `NoSecrets` immediately.
    NoSecrets,
}

/// Turn NetworkManager's hints into the secret kind shown at the prompt.
///
/// An `x-vpn-message:` hint is text for the user, not a secret key. The first
/// other hint names the key; OpenVPN normally sends `password`, so that is the
/// fallback when NetworkManager sends no key hint at all.
fn vpn_kind(name: &str, hints: &[String]) -> SecretKind {
    let mut key = None;
    let mut message = None;
    for hint in hints {
        if let Some(text) = hint.strip_prefix("x-vpn-message:") {
            if message.is_none() {
                message = Some(text.to_owned());
            }
        } else if key.is_none() {
            key = Some(hint.clone());
        }
    }
    SecretKind::Vpn {
        name: name.to_owned(),
        key: key.unwrap_or_else(|| "password".into()),
        message,
    }
}

/// Decide whether a request belongs to nmrui's own attempt.
///
/// Only an interactive Wi-Fi PSK or VPN request whose connection UUID parses
/// is forwarded. Everything else — 802.1X, mobile broadband, autoconnect,
/// other apps — is answered `NoSecrets` so NetworkManager can try another
/// agent. Pure so it can be tested without D-Bus.
#[must_use]
pub fn decide(
    flags: SecretAgentFlags,
    setting: &SecretSetting,
    connection_uuid: &str,
    connection_id: &str,
    hints: &[String],
) -> RequestDecision {
    if !flags.contains(SecretAgentFlags::ALLOW_INTERACTION) {
        return RequestDecision::NoSecrets;
    }
    let Ok(connection) = Uuid::parse_str(connection_uuid) else {
        return RequestDecision::NoSecrets;
    };
    let kind = match setting {
        SecretSetting::WifiPsk { ssid } => SecretKind::WifiPsk { ssid: ssid.clone() },
        SecretSetting::Vpn { .. } => vpn_kind(connection_id, hints),
        _ => return RequestDecision::NoSecrets,
    };
    RequestDecision::Forward { connection, kind }
}

/// A boxed responder future, so [`Responder`] can be a trait object.
type RespondFuture = Pin<Box<dyn Future<Output = Result<(), AgentError>> + Send>>;

/// The response side of one NetworkManager request.
///
/// Abstracted away from [`SecretResponder`] so the glue can be driven without a
/// D-Bus connection in tests; only nmrs itself can build a `SecretResponder`.
trait Responder: Send {
    fn wifi_psk(self: Box<Self>, psk: String) -> RespondFuture;
    fn vpn_secrets(self: Box<Self>, secrets: HashMap<String, String>) -> RespondFuture;
    fn cancel(self: Box<Self>) -> RespondFuture;
    fn no_secrets(self: Box<Self>) -> RespondFuture;
}

impl Responder for SecretResponder {
    fn wifi_psk(self: Box<Self>, psk: String) -> RespondFuture {
        Box::pin(async move { (*self).wifi_psk(psk).await })
    }

    fn vpn_secrets(self: Box<Self>, secrets: HashMap<String, String>) -> RespondFuture {
        Box::pin(async move { (*self).vpn_secrets(secrets).await })
    }

    fn cancel(self: Box<Self>) -> RespondFuture {
        Box::pin(async move { (*self).cancel().await })
    }

    fn no_secrets(self: Box<Self>) -> RespondFuture {
        Box::pin(async move { (*self).no_secrets().await })
    }
}

/// The parts of a NetworkManager request the glue needs.
struct Incoming {
    connection_uuid: String,
    connection_id: String,
    connection_path: String,
    setting: SecretSetting,
    hints: Vec<String>,
    flags: SecretAgentFlags,
    responder: Box<dyn Responder>,
}

impl Incoming {
    fn from_request(request: SecretRequest) -> Self {
        Self {
            connection_uuid: request.connection_uuid,
            connection_id: request.connection_id,
            connection_path: request.connection_path.to_string(),
            setting: request.setting,
            hints: request.hints,
            flags: request.flags,
            responder: Box::new(request.responder),
        }
    }

    fn uuid(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.connection_uuid).ok()
    }

    fn is_wifi_psk(&self) -> bool {
        matches!(self.setting, SecretSetting::WifiPsk { .. })
    }
}

/// A pending request, kept until the UI answers it or NetworkManager cancels.
struct Pending {
    responder: Box<dyn Responder>,
    connection_path: String,
    uuid: Uuid,
    connection_id: String,
}

/// A password typed at the prompt with "remember" on, waiting for the UI to
/// report whether its connection attempt succeeded (`AgentReply::Commit`) or
/// not (`AgentReply::Discard`).
///
/// NetworkManager keeps agent-owned secrets returned by `GetSecrets` in memory
/// only and never sends `SaveSecrets` for them, so the agent cannot wait for
/// NetworkManager here; the attempt's own result decides.
struct PendingSave {
    connection_path: String,
    uuid: Uuid,
    connection_id: String,
    secret: Secret,
    created: Instant,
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
    store: Arc<dyn SecretStore>,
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
    tokio::spawn(run(handle, requests, reply_rx, event_tx, store));
    None
}

/// The glue loop: NetworkManager requests in, UI replies and wallet answers out.
async fn run(
    handle: SecretAgentHandle,
    mut requests: fmpsc::Receiver<SecretRequest>,
    mut replies: mpsc::Receiver<AgentReply>,
    event_tx: mpsc::Sender<BackendEvent>,
    store: Arc<dyn SecretStore>,
) {
    let mut engine = Engine::new(store);
    let mut handle_events = spawn_handle_forwarder(handle);
    // Lookups run in their own tasks so a slow wallet never stalls the loop for
    // other requests. The sender stays alive for the loop's lifetime.
    let (lookup_tx, mut lookup_rx) =
        mpsc::channel::<(Incoming, Result<Option<Secret>, StoreError>)>(8);

    loop {
        engine.prune_saves(Instant::now());

        tokio::select! {
            request = requests.next() => {
                let Some(request) = request else { break };
                let incoming = Incoming::from_request(request);
                if let Some(incoming) = engine.handle_request(incoming, &event_tx).await {
                    spawn_lookup(Arc::clone(&engine.store), lookup_tx.clone(), incoming);
                }
            }
            event = handle_events.recv() => {
                match event {
                    Some(HandleEvent::Cancellation(reason)) => {
                        engine.cancel_pending(&reason, &event_tx).await;
                    }
                    Some(HandleEvent::Store(event)) => {
                        engine.handle_store_event(event, &event_tx).await;
                    }
                    None => break,
                }
            }
            reply = replies.recv() => {
                let Some(reply) = reply else { break };
                engine.handle_reply(reply, &event_tx).await;
            }
            result = lookup_rx.recv() => {
                if let Some((incoming, result)) = result {
                    engine.handle_lookup(incoming, result, &event_tx).await;
                }
            }
        }
    }
}

/// One event from the nmrs handle, funnelled into a single channel.
enum HandleEvent {
    Cancellation(CancelReason),
    Store(SecretStoreEvent),
}

/// Forward cancellations and store events from `handle` to one channel.
///
/// nmrs exposes the two streams as separate `&mut` borrows of the same handle,
/// so they cannot be awaited together. Cancellations are awaited (they must
/// close a prompt promptly) and store events are polled; the timer wakes the
/// task to pick them up. `handle` is kept alive here for the process lifetime.
fn spawn_handle_forwarder(mut handle: SecretAgentHandle) -> mpsc::Receiver<HandleEvent> {
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let mut poll = tokio::time::interval(Duration::from_millis(100));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            while let Ok(event) = handle.store_events().try_recv() {
                if tx.send(HandleEvent::Store(event)).await.is_err() {
                    return;
                }
            }
            tokio::select! {
                reason = handle.cancellations().next() => {
                    match reason {
                        Some(reason) => {
                            if tx.send(HandleEvent::Cancellation(reason)).await.is_err() {
                                return;
                            }
                        }
                        None => return,
                    }
                }
                _ = poll.tick() => {}
            }
        }
    });
    rx
}

/// Look up `incoming`'s PSK in the wallet and send the result back to the loop.
///
/// The lookup runs in its own task so a slow wallet never stalls the glue loop
/// for other requests; a lookup slower than [`LOOKUP_TIMEOUT`] counts as a miss.
fn spawn_lookup(
    store: Arc<dyn SecretStore>,
    tx: mpsc::Sender<(Incoming, Result<Option<Secret>, StoreError>)>,
    incoming: Incoming,
) {
    tokio::spawn(async move {
        let Some(uuid) = incoming.uuid() else {
            let _ = tx.send((incoming, Ok(None))).await;
            return;
        };
        let result = match tokio::time::timeout(LOOKUP_TIMEOUT, store.lookup_psk(uuid)).await {
            Ok(result) => result,
            Err(_) => {
                tracing::debug!("wallet lookup timed out");
                Ok(None)
            }
        };
        let _ = tx.send((incoming, result)).await;
    });
}

/// The wallet/UI state machine, independent of the D-Bus handle.
struct Engine {
    store: Arc<dyn SecretStore>,
    pending: HashMap<SecretRequestId, Pending>,
    pending_saves: HashMap<SecretRequestId, PendingSave>,
    seen_paths: HashMap<String, Uuid>,
    warned_unavailable: bool,
    next_id: u64,
}

impl Engine {
    fn new(store: Arc<dyn SecretStore>) -> Self {
        Self {
            store,
            pending: HashMap::new(),
            pending_saves: HashMap::new(),
            seen_paths: HashMap::new(),
            warned_unavailable: false,
            next_id: 0,
        }
    }

    /// Discard pending saves that waited longer than [`PENDING_SAVE_TTL`].
    fn prune_saves(&mut self, now: Instant) {
        self.pending_saves
            .retain(|_, save| now.duration_since(save.created) < PENDING_SAVE_TTL);
    }

    /// Process an incoming request.
    ///
    /// Returns `Some(incoming)` when the caller should look up the PSK and feed
    /// the result back to [`Engine::handle_lookup`]; `None` when the request was
    /// already handled.
    async fn handle_request(
        &mut self,
        incoming: Incoming,
        event_tx: &mpsc::Sender<BackendEvent>,
    ) -> Option<Incoming> {
        if let Some(uuid) = incoming.uuid() {
            self.seen_paths
                .insert(incoming.connection_path.clone(), uuid);
        }
        // A fresh request for this connection means NetworkManager rejected or
        // dropped the earlier answer: that password must not be saved.
        self.drop_saves_for(&incoming.connection_path);

        // Every Wi-Fi PSK request without `REQUEST_NEW` consults the wallet,
        // even a non-interactive autoconnect or one that is not nmrui's own
        // attempt. nm-applet answers those from the wallet too.
        let lookup = incoming.is_wifi_psk()
            && incoming.uuid().is_some()
            && !incoming.flags.contains(SecretAgentFlags::REQUEST_NEW);
        if lookup {
            return Some(incoming);
        }
        self.route(incoming, event_tx).await;
        None
    }

    /// Use a completed wallet lookup, then prompt or refuse on a miss.
    async fn handle_lookup(
        &mut self,
        incoming: Incoming,
        result: Result<Option<Secret>, StoreError>,
        event_tx: &mpsc::Sender<BackendEvent>,
    ) {
        match result {
            Ok(Some(secret)) => {
                // A hit answers without any UI event.
                if let Err(error) = incoming
                    .responder
                    .wifi_psk(secret.expose().to_owned())
                    .await
                {
                    tracing::debug!(%error, "cannot answer secret request from the wallet");
                }
                return;
            }
            Ok(None) => {}
            Err(error) if error.is_unavailable() => {
                self.note_store_unavailable(event_tx).await;
            }
            Err(error) => {
                tracing::debug!(%error, "secret lookup failed");
            }
        }
        self.route(incoming, event_tx).await;
    }

    /// Forward to the UI or refuse, as [`decide`] says.
    async fn route(&mut self, incoming: Incoming, event_tx: &mpsc::Sender<BackendEvent>) {
        match decide(
            incoming.flags,
            &incoming.setting,
            &incoming.connection_uuid,
            &incoming.connection_id,
            &incoming.hints,
        ) {
            RequestDecision::NoSecrets => {
                if let Err(error) = incoming.responder.no_secrets().await {
                    tracing::debug!(%error, "cannot refuse secret request");
                }
            }
            RequestDecision::Forward { connection, kind } => {
                let id = SecretRequestId::new(self.next_id);
                self.next_id = self.next_id.wrapping_add(1);
                self.pending.insert(
                    id,
                    Pending {
                        responder: incoming.responder,
                        connection_path: incoming.connection_path,
                        uuid: connection,
                        connection_id: incoming.connection_id,
                    },
                );
                let event = BackendEvent::SecretRequested {
                    request: id,
                    connection,
                    kind,
                };
                if event_tx.send(event).await.is_err() {
                    // The UI is gone; release the responder so NetworkManager is
                    // not left waiting for a prompt that can never be answered.
                    if let Some(pending) = self.pending.remove(&id) {
                        let _ = pending.responder.no_secrets().await;
                    }
                }
            }
        }
    }

    /// Record that the wallet is unusable and toast about it, once per run.
    async fn note_store_unavailable(&mut self, event_tx: &mpsc::Sender<BackendEvent>) {
        if self.warned_unavailable {
            return;
        }
        self.warned_unavailable = true;
        let event = BackendEvent::WalletProblem {
            message: "wallet locked or unavailable; asking for passwords".into(),
            unavailable: true,
        };
        let _ = event_tx.send(event).await;
    }

    async fn cancel_pending(
        &mut self,
        reason: &CancelReason,
        event_tx: &mpsc::Sender<BackendEvent>,
    ) {
        let path = reason.connection_path.as_str();
        let cancelled = self
            .pending
            .iter()
            .filter(|(_, request)| request.connection_path == path)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for request in cancelled {
            self.pending.remove(&request);
            let event = BackendEvent::SecretRequestCancelled { request };
            if event_tx.send(event).await.is_err() {
                tracing::debug!(request = request.get(), "cannot deliver cancellation");
            }
        }
    }

    async fn respond(&mut self, request: SecretRequestId, answer: SecretAnswer) {
        let Some(pending) = self.pending.remove(&request) else {
            tracing::debug!(
                request = request.get(),
                "ignoring reply for an unknown or expired secret request"
            );
            return;
        };
        // Never log the secret itself.
        let result = match answer {
            SecretAnswer::Psk(secret, remember) => {
                if remember {
                    self.pending_saves.insert(
                        request,
                        PendingSave {
                            connection_path: pending.connection_path.clone(),
                            uuid: pending.uuid,
                            connection_id: pending.connection_id.clone(),
                            secret: secret.clone(),
                            created: Instant::now(),
                        },
                    );
                }
                pending.responder.wifi_psk(secret.expose().to_owned()).await
            }
            SecretAnswer::Vpn(key, secret) => {
                let secrets = HashMap::from([(key, secret.expose().to_owned())]);
                pending.responder.vpn_secrets(secrets).await
            }
            SecretAnswer::Cancel => {
                self.drop_saves_for(&pending.connection_path);
                pending.responder.cancel().await
            }
            SecretAnswer::NoSecrets => {
                self.drop_saves_for(&pending.connection_path);
                pending.responder.no_secrets().await
            }
        };
        if let Err(error) = result {
            tracing::debug!(request = request.get(), %error, "cannot answer secret request");
        }
    }

    /// Forget every pending save for `connection_path`.
    fn drop_saves_for(&mut self, connection_path: &str) {
        self.pending_saves
            .retain(|_, save| save.connection_path != connection_path);
    }

    async fn handle_reply(&mut self, reply: AgentReply, event_tx: &mpsc::Sender<BackendEvent>) {
        match reply {
            AgentReply::Answer(request, answer) => self.respond(request, answer).await,
            AgentReply::Commit(request) => self.commit(request, event_tx).await,
            AgentReply::Discard(request) => {
                self.pending_saves.remove(&request);
            }
        }
    }

    /// The attempt `request` belonged to succeeded: save its password.
    async fn commit(&mut self, request: SecretRequestId, event_tx: &mpsc::Sender<BackendEvent>) {
        let Some(save) = self.pending_saves.remove(&request) else {
            // "remember" was off, the save expired, or a newer request
            // superseded it.
            return;
        };
        if let Err(error) = self
            .store
            .store_psk(save.uuid, &save.connection_id, &save.secret)
            .await
        {
            warn(
                event_tx,
                format!("could not save password to wallet: {error}"),
            )
            .await;
        }
    }

    async fn handle_store_event(
        &mut self,
        event: SecretStoreEvent,
        event_tx: &mpsc::Sender<BackendEvent>,
    ) {
        match event {
            SecretStoreEvent::Save { connection_path } => {
                // Only sent when a client updates a connection over D-Bus, and
                // nmrs does not pass the secrets along; saving is driven by
                // `AgentReply::Commit` instead.
                tracing::debug!(path = %connection_path.as_str(), "ignoring SaveSecrets");
            }
            SecretStoreEvent::Delete { connection_path } => {
                let path = connection_path.to_string();
                let Some(uuid) = self.seen_paths.get(&path).copied() else {
                    tracing::debug!(path = %path, "ignoring delete for a connection not seen this run");
                    return;
                };
                if let Err(error) = self.store.delete(uuid).await {
                    warn(
                        event_tx,
                        format!("could not delete password from wallet: {error}"),
                    )
                    .await;
                }
            }
            _ => {}
        }
    }
}

/// Send a wallet warning toast to the UI.
async fn warn(event_tx: &mpsc::Sender<BackendEvent>, message: String) {
    let event = BackendEvent::WalletProblem {
        message,
        unavailable: false,
    };
    let _ = event_tx.send(event).await;
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{Arc, mpsc as std_mpsc},
    };

    use super::{Engine, Incoming, RequestDecision, Responder, decide, spawn_lookup};
    use crate::action::{
        AgentReply, BackendEvent, Secret, SecretAnswer, SecretKind, SecretRequestId,
    };
    use crate::nm::secrets::{FakeMode, FakeStore, SecretStore, StoreError};
    use nmrs::agent::{SecretAgentFlags, SecretSetting, SecretStoreEvent};
    use nmrs::raw::zvariant::OwnedObjectPath;
    use tokio::sync::mpsc;
    use uuid::Uuid;

    const UUID: &str = "11111111-1111-1111-1111-111111111111";
    const PATH: &str = "/org/freedesktop/NetworkManager/Settings/1";

    fn uuid() -> Uuid {
        Uuid::parse_str(UUID).unwrap()
    }

    fn wifi() -> SecretSetting {
        SecretSetting::WifiPsk {
            ssid: "home-5G".into(),
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum TestReply {
        Psk(String),
        VpnSecrets(HashMap<String, String>),
        Cancel,
        NoSecrets,
    }

    struct FakeResponder {
        tx: std_mpsc::Sender<TestReply>,
    }

    impl Responder for FakeResponder {
        fn wifi_psk(self: Box<Self>, psk: String) -> super::RespondFuture {
            Box::pin(async move {
                let _ = self.tx.send(TestReply::Psk(psk));
                Ok(())
            })
        }

        fn vpn_secrets(self: Box<Self>, secrets: HashMap<String, String>) -> super::RespondFuture {
            Box::pin(async move {
                let _ = self.tx.send(TestReply::VpnSecrets(secrets));
                Ok(())
            })
        }

        fn cancel(self: Box<Self>) -> super::RespondFuture {
            Box::pin(async move {
                let _ = self.tx.send(TestReply::Cancel);
                Ok(())
            })
        }

        fn no_secrets(self: Box<Self>) -> super::RespondFuture {
            Box::pin(async move {
                let _ = self.tx.send(TestReply::NoSecrets);
                Ok(())
            })
        }
    }

    fn fake_responder() -> (Box<dyn Responder>, std_mpsc::Receiver<TestReply>) {
        let (tx, rx) = std_mpsc::channel();
        (Box::new(FakeResponder { tx }), rx)
    }

    fn incoming(flags: SecretAgentFlags, responder: Box<dyn Responder>) -> Incoming {
        Incoming {
            connection_uuid: UUID.into(),
            connection_id: "home-5G".into(),
            connection_path: PATH.into(),
            setting: wifi(),
            hints: Vec::new(),
            flags,
            responder,
        }
    }

    fn vpn_incoming(hints: Vec<String>, responder: Box<dyn Responder>) -> Incoming {
        Incoming {
            connection_uuid: UUID.into(),
            connection_id: "work-vpn".into(),
            connection_path: PATH.into(),
            setting: vpn(),
            hints,
            flags: SecretAgentFlags::ALLOW_INTERACTION,
            responder,
        }
    }

    fn engine(store: &Arc<FakeStore>) -> Engine {
        Engine::new(Arc::clone(store) as Arc<dyn SecretStore>)
    }

    /// Open a prompt for a normal interactive request and return its id.
    async fn open_prompt(
        engine: &mut Engine,
        event_tx: &mpsc::Sender<BackendEvent>,
        event_rx: &mut mpsc::Receiver<BackendEvent>,
    ) -> SecretRequestId {
        let (responder, _rx) = fake_responder();
        let request = incoming(
            SecretAgentFlags::ALLOW_INTERACTION | SecretAgentFlags::USER_REQUESTED,
            responder,
        );
        let request = engine
            .handle_request(request, event_tx)
            .await
            .expect("expected a lookup step");
        engine.handle_lookup(request, Ok(None), event_tx).await;
        match event_rx.try_recv() {
            Ok(BackendEvent::SecretRequested { request, .. }) => request,
            _ => panic!("expected SecretRequested"),
        }
    }

    fn save_event(path: &str) -> SecretStoreEvent {
        SecretStoreEvent::Save {
            connection_path: OwnedObjectPath::try_from(path).unwrap(),
        }
    }

    fn delete_event(path: &str) -> SecretStoreEvent {
        SecretStoreEvent::Delete {
            connection_path: OwnedObjectPath::try_from(path).unwrap(),
        }
    }

    fn vpn() -> SecretSetting {
        SecretSetting::Vpn {
            service_type: "org.freedesktop.NetworkManager.openvpn".into(),
            user_name: None,
        }
    }

    fn hints(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn interactive_wifi_psk_is_forwarded() {
        let decision = decide(
            SecretAgentFlags::ALLOW_INTERACTION | SecretAgentFlags::USER_REQUESTED,
            &wifi(),
            UUID,
            "home-5G",
            &[],
        );
        assert_eq!(
            decision,
            RequestDecision::Forward {
                connection: uuid(),
                kind: SecretKind::WifiPsk {
                    ssid: "home-5G".into(),
                },
            }
        );
    }

    #[test]
    fn interactive_vpn_password_is_forwarded() {
        let decision = decide(
            SecretAgentFlags::ALLOW_INTERACTION,
            &vpn(),
            UUID,
            "work-vpn",
            &hints(&["password"]),
        );
        assert_eq!(
            decision,
            RequestDecision::Forward {
                connection: uuid(),
                kind: SecretKind::Vpn {
                    name: "work-vpn".into(),
                    key: "password".into(),
                    message: None,
                },
            }
        );
    }

    #[test]
    fn vpn_message_hint_is_not_a_secret_key() {
        let decision = decide(
            SecretAgentFlags::ALLOW_INTERACTION,
            &vpn(),
            UUID,
            "work-vpn",
            &hints(&["x-vpn-message:Enter your OTP", "challenge"]),
        );
        assert_eq!(
            decision,
            RequestDecision::Forward {
                connection: uuid(),
                kind: SecretKind::Vpn {
                    name: "work-vpn".into(),
                    key: "challenge".into(),
                    message: Some("Enter your OTP".into()),
                },
            }
        );
    }

    #[test]
    fn vpn_without_hints_asks_for_a_password() {
        let decision = decide(
            SecretAgentFlags::ALLOW_INTERACTION,
            &vpn(),
            UUID,
            "work-vpn",
            &[],
        );
        assert_eq!(
            decision,
            RequestDecision::Forward {
                connection: uuid(),
                kind: SecretKind::Vpn {
                    name: "work-vpn".into(),
                    key: "password".into(),
                    message: None,
                },
            }
        );
    }

    #[test]
    fn requests_without_interaction_are_refused() {
        assert_eq!(
            decide(SecretAgentFlags::REQUEST_NEW, &wifi(), UUID, "home-5G", &[]),
            RequestDecision::NoSecrets
        );
        assert_eq!(
            decide(
                SecretAgentFlags::REQUEST_NEW,
                &vpn(),
                UUID,
                "work-vpn",
                &hints(&["password"]),
            ),
            RequestDecision::NoSecrets
        );
    }

    #[test]
    fn other_settings_are_refused() {
        assert_eq!(
            decide(
                SecretAgentFlags::ALLOW_INTERACTION,
                &SecretSetting::WifiEap {
                    identity: None,
                    method: None,
                },
                UUID,
                "wifi",
                &[],
            ),
            RequestDecision::NoSecrets
        );
        assert_eq!(
            decide(
                SecretAgentFlags::ALLOW_INTERACTION,
                &SecretSetting::Gsm,
                UUID,
                "mobile",
                &[],
            ),
            RequestDecision::NoSecrets
        );
    }

    #[test]
    fn unparseable_connection_uuid_is_refused() {
        assert_eq!(
            decide(
                SecretAgentFlags::ALLOW_INTERACTION,
                &wifi(),
                "not-a-uuid",
                "home-5G",
                &[],
            ),
            RequestDecision::NoSecrets
        );
        assert_eq!(
            decide(
                SecretAgentFlags::ALLOW_INTERACTION,
                &wifi(),
                "",
                "home-5G",
                &[],
            ),
            RequestDecision::NoSecrets
        );
    }

    #[tokio::test]
    async fn wallet_hit_answers_without_a_ui_event() {
        let store = Arc::new(FakeStore::new());
        store.set_psk(uuid(), "from-wallet");
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let (responder, reply_rx) = fake_responder();
        let request = incoming(SecretAgentFlags::empty(), responder);
        let request = engine
            .handle_request(request, &event_tx)
            .await
            .expect("lookup step");
        let result = store.lookup_psk(uuid()).await;
        engine.handle_lookup(request, result, &event_tx).await;

        assert_eq!(
            reply_rx.try_recv().unwrap(),
            TestReply::Psk("from-wallet".into())
        );
        assert!(event_rx.try_recv().is_err(), "a hit must not touch the UI");
    }

    #[tokio::test]
    async fn request_new_skips_the_lookup() {
        let store = Arc::new(FakeStore::new());
        store.set_psk(uuid(), "from-wallet");
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let (responder, _reply_rx) = fake_responder();
        let request = incoming(
            SecretAgentFlags::ALLOW_INTERACTION | SecretAgentFlags::REQUEST_NEW,
            responder,
        );
        assert!(engine.handle_request(request, &event_tx).await.is_none());
        assert_eq!(
            store.lookups(),
            0,
            "REQUEST_NEW must not consult the wallet"
        );
        assert!(matches!(
            event_rx.try_recv(),
            Ok(BackendEvent::SecretRequested { .. })
        ));
    }

    #[tokio::test]
    async fn vpn_request_skips_the_wallet_and_answers_with_vpn_secrets() {
        let store = Arc::new(FakeStore::new());
        store.set_psk(uuid(), "from-wallet");
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let (responder, reply_rx) = fake_responder();
        assert!(
            engine
                .handle_request(vpn_incoming(hints(&["password"]), responder), &event_tx)
                .await
                .is_none(),
            "a VPN request must not wait for a wallet lookup"
        );
        assert_eq!(store.lookups(), 0);
        let request = match event_rx.try_recv() {
            Ok(BackendEvent::SecretRequested {
                request,
                connection,
                kind,
            }) => {
                assert_eq!(connection, uuid());
                assert_eq!(
                    kind,
                    SecretKind::Vpn {
                        name: "work-vpn".into(),
                        key: "password".into(),
                        message: None,
                    }
                );
                request
            }
            _ => panic!("expected SecretRequested"),
        };

        engine
            .respond(
                request,
                SecretAnswer::Vpn("password".into(), Secret::new("s3cret".into())),
            )
            .await;

        assert_eq!(
            reply_rx.try_recv().unwrap(),
            TestReply::VpnSecrets(HashMap::from([(
                "password".to_owned(),
                "s3cret".to_owned()
            )]))
        );
    }

    #[tokio::test]
    async fn locked_store_is_a_miss_with_one_toast() {
        let store = Arc::new(FakeStore::new());
        store.set_mode(FakeMode::Locked);
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        // First request: the wallet is locked, so the prompt opens after one
        // warning toast.
        let (responder, reply_rx) = fake_responder();
        let request = incoming(
            SecretAgentFlags::ALLOW_INTERACTION | SecretAgentFlags::USER_REQUESTED,
            responder,
        );
        let request = engine
            .handle_request(request, &event_tx)
            .await
            .expect("lookup step");
        engine
            .handle_lookup(request, Err(StoreError::Locked), &event_tx)
            .await;
        assert!(matches!(
            event_rx.try_recv(),
            Ok(BackendEvent::WalletProblem {
                unavailable: true,
                ..
            })
        ));
        assert!(matches!(
            event_rx.try_recv(),
            Ok(BackendEvent::SecretRequested { .. })
        ));
        assert!(reply_rx.try_recv().is_err());
        assert!(engine.warned_unavailable);

        // Second request: no second toast.
        let (responder, _reply_rx) = fake_responder();
        let request = incoming(
            SecretAgentFlags::ALLOW_INTERACTION | SecretAgentFlags::USER_REQUESTED,
            responder,
        );
        let request = engine
            .handle_request(request, &event_tx)
            .await
            .expect("lookup step");
        engine
            .handle_lookup(request, Err(StoreError::Locked), &event_tx)
            .await;
        assert!(matches!(
            event_rx.try_recv(),
            Ok(BackendEvent::SecretRequested { .. })
        ));
        assert!(event_rx.try_recv().is_err(), "only one warning toast");
    }

    /// Answer the prompt `request` with "typed", remember on or off.
    async fn answer(engine: &mut Engine, request: SecretRequestId, remember: bool) {
        engine
            .respond(
                request,
                SecretAnswer::Psk(Secret::new("typed".into()), remember),
            )
            .await;
    }

    async fn commit(
        engine: &mut Engine,
        request: SecretRequestId,
        event_tx: &mpsc::Sender<BackendEvent>,
    ) {
        engine
            .handle_reply(AgentReply::Commit(request), event_tx)
            .await;
    }

    #[tokio::test]
    async fn remembered_password_is_stored_when_the_attempt_succeeds() {
        let store = Arc::new(FakeStore::new());
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let request = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        answer(&mut engine, request, true).await;
        assert!(
            store.stored().is_empty(),
            "nothing is saved before the outcome"
        );

        commit(&mut engine, request, &event_tx).await;
        assert_eq!(
            store.stored(),
            vec![(uuid(), "home-5G".to_owned(), "typed".to_owned())]
        );
    }

    #[tokio::test]
    async fn save_secrets_from_network_manager_does_not_store() {
        // NetworkManager never sends SaveSecrets for agent-owned secrets it got
        // during activation; a stray one must not trigger a save either.
        let store = Arc::new(FakeStore::new());
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let request = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        answer(&mut engine, request, true).await;
        engine.handle_store_event(save_event(PATH), &event_tx).await;
        assert!(store.stored().is_empty());
    }

    #[tokio::test]
    async fn discarded_password_is_never_stored() {
        let store = Arc::new(FakeStore::new());
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let request = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        answer(&mut engine, request, true).await;
        engine
            .handle_reply(AgentReply::Discard(request), &event_tx)
            .await;
        commit(&mut engine, request, &event_tx).await;
        assert!(store.stored().is_empty());
    }

    #[tokio::test]
    async fn password_without_remember_is_not_stored() {
        let store = Arc::new(FakeStore::new());
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let request = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        answer(&mut engine, request, false).await;
        commit(&mut engine, request, &event_tx).await;
        assert!(store.stored().is_empty());
    }

    #[tokio::test]
    async fn a_new_request_for_the_connection_supersedes_the_earlier_answer() {
        // NetworkManager asking again (e.g. after a wrong password) means the
        // first answer was rejected: it must not be saved later.
        let store = Arc::new(FakeStore::new());
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let first = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        answer(&mut engine, first, true).await;
        let _second = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        commit(&mut engine, first, &event_tx).await;
        assert!(store.stored().is_empty());
    }

    #[tokio::test]
    async fn cancelled_prompt_saves_nothing() {
        let store = Arc::new(FakeStore::new());
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let request = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        engine.respond(request, SecretAnswer::Cancel).await;
        commit(&mut engine, request, &event_tx).await;
        assert!(store.stored().is_empty());
    }

    #[tokio::test]
    async fn pending_save_expires_after_three_minutes() {
        let store = Arc::new(FakeStore::new());
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let request = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        answer(&mut engine, request, true).await;
        engine.prune_saves(std::time::Instant::now() + std::time::Duration::from_secs(181));
        commit(&mut engine, request, &event_tx).await;
        assert!(store.stored().is_empty());
    }

    #[tokio::test]
    async fn delete_uses_the_uuid_seen_in_a_request() {
        let store = Arc::new(FakeStore::new());
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let _ = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        engine
            .handle_store_event(delete_event(PATH), &event_tx)
            .await;
        assert_eq!(store.deleted(), vec![uuid()]);
    }

    #[tokio::test]
    async fn delete_for_an_unknown_path_is_ignored() {
        let store = Arc::new(FakeStore::new());
        let mut engine = engine(&store);
        let (event_tx, _event_rx) = mpsc::channel(16);

        engine
            .handle_store_event(
                delete_event("/org/freedesktop/NetworkManager/Settings/99"),
                &event_tx,
            )
            .await;
        assert!(store.deleted().is_empty());
    }

    #[tokio::test]
    async fn store_failure_is_a_warning() {
        let store = Arc::new(FakeStore::new());
        store.set_mode(FakeMode::Unavailable);
        let mut engine = engine(&store);
        let (event_tx, mut event_rx) = mpsc::channel(16);

        let request = open_prompt(&mut engine, &event_tx, &mut event_rx).await;
        engine
            .respond(
                request,
                SecretAnswer::Psk(Secret::new("typed".into()), true),
            )
            .await;
        commit(&mut engine, request, &event_tx).await;

        assert!(matches!(
            event_rx.try_recv(),
            Ok(BackendEvent::WalletProblem {
                unavailable: false,
                message,
            }) if message.starts_with("could not save password to wallet")
        ));
    }

    #[tokio::test]
    async fn spawned_lookup_feeds_the_result_back() {
        let store = Arc::new(FakeStore::new());
        store.set_psk(uuid(), "from-wallet");
        let (responder, _reply_rx) = fake_responder();
        let request = incoming(SecretAgentFlags::empty(), responder);
        let (tx, mut rx) = mpsc::channel(4);
        spawn_lookup(Arc::clone(&store) as Arc<dyn SecretStore>, tx, request);

        let (request, result) = rx.recv().await.expect("lookup result");
        assert_eq!(result.unwrap().unwrap().expose(), "from-wallet");
        // Drop the request (and its responder) without answering.
        drop(request);
    }
}
