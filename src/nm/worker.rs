//! Sequential NetworkManager worker.
//!
//! The worker owns the backend, serializes control operations, coalesces
//! monitor nudges, and runs each activation in an abortable child task.

use std::{fs::File, io::Read, path::Path, sync::Arc, time::Duration};

use futures::StreamExt;
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, sleep_until},
};
use zeroize::Zeroize;

use crate::action::{AgentReply, BackendEvent, Command, Operation, Secret, WalletChange};
use crate::nm::secrets::SecretStore;
use crate::nm::{AppError, NetworkBackend};

const NUDGE_DEBOUNCE: Duration = Duration::from_millis(500);
/// Snapshots closer together than this are duplicates of one refresh.
const REFRESH_COALESCE: Duration = Duration::from_millis(500);
/// The largest wg-quick file nmrui is willing to read, in bytes.
const MAX_IMPORT_BYTES: u64 = 1024 * 1024;

/// Whether a snapshot was produced too recently for another scheduled refresh.
fn refreshed_recently(last_refresh: Option<Instant>, now: Instant) -> bool {
    last_refresh.is_some_and(|last| now.saturating_duration_since(last) < REFRESH_COALESCE)
}

/// Run the worker until the command channel closes.
pub async fn run<B: NetworkBackend>(
    backend: Arc<B>,
    mut command_rx: mpsc::Receiver<Command>,
    event_tx: mpsc::Sender<BackendEvent>,
    agent_tx: mpsc::Sender<AgentReply>,
    store: Arc<dyn SecretStore>,
) {
    let (nudge_tx, mut nudge_rx) = mpsc::unbounded_channel();
    spawn_monitor(Arc::clone(&backend), nudge_tx);

    let mut current: Option<(crate::state::connect::AttemptId, JoinHandle<()>)> = None;
    let mut monitor_open = true;
    let mut refresh_at: Option<Instant> = None;
    let mut last_refresh: Option<Instant> = None;

    loop {
        tokio::select! {
            command = command_rx.recv() => {
                let Some(command) = command else { break };
                // Commands stay responsive while a monitor refresh is pending.
                let refreshed = handle_command(
                    command,
                    &backend,
                    &event_tx,
                    &agent_tx,
                    &store,
                    &mut current,
                    last_refresh,
                )
                .await;
                if refreshed {
                    last_refresh = Some(Instant::now());
                    // This snapshot covers the change the pending nudge saw.
                    refresh_at = None;
                }
            }
            nudge = nudge_rx.recv(), if monitor_open => {
                if nudge.is_some() {
                    // A change can arrive just after a snapshot (for example
                    // DHCP state right after connecting), so a nudge always
                    // leads to a refresh unless one is already pending. The
                    // debounce is not restarted by later nudges: a steady
                    // stream of property changes would otherwise starve it.
                    // Nudges are received while one is pending so none stays
                    // queued to replay after a command's own refresh.
                    if refresh_at.is_none() {
                        refresh_at = Some(Instant::now() + NUDGE_DEBOUNCE);
                    }
                } else {
                    // Monitor task ended; keep serving commands without
                    // spinning on the closed channel.
                    monitor_open = false;
                }
            }
            _ = sleep_until(refresh_at.unwrap_or_else(Instant::now)), if refresh_at.is_some() => {
                refresh_at = None;
                while nudge_rx.try_recv().is_ok() {}
                if refresh(&backend, &event_tx).await {
                    last_refresh = Some(Instant::now());
                }
            }
        }
    }

    if let Some((_, handle)) = current.take() {
        handle.abort();
        let _ = handle.await;
    }
}

async fn handle_command<B: NetworkBackend>(
    command: Command,
    backend: &Arc<B>,
    event_tx: &mpsc::Sender<BackendEvent>,
    agent_tx: &mpsc::Sender<AgentReply>,
    store: &Arc<dyn SecretStore>,
    current: &mut Option<(crate::state::connect::AttemptId, JoinHandle<()>)>,
    last_refresh: Option<Instant>,
) -> bool {
    let mut refreshed = false;
    match command {
        Command::RefreshAll => {
            // The app's periodic ticker can land right after a command or
            // monitor refresh; that snapshot already covers it.
            if !refreshed_recently(last_refresh, Instant::now()) {
                refreshed = refresh(backend, event_tx).await;
            }
        }
        Command::Scan => {
            let result = backend.scan().await;
            let ok = result.is_ok();
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::Scan,
                    result,
                },
            )
            .await;
            if ok {
                refreshed = refresh(backend, event_tx).await;
            }
        }
        Command::Activate {
            attempt,
            target,
            secret,
        } => {
            if let Some((_, handle)) = current.take() {
                handle.abort();
                let _ = handle.await;
            }
            let backend = Arc::clone(backend);
            let event_tx = event_tx.clone();
            let handle = tokio::spawn(async move {
                let result = backend
                    .activate(&target, secret.as_ref().map(Secret::expose))
                    .await;
                let _ = event_tx
                    .send(BackendEvent::ActivationResult {
                        attempt,
                        target,
                        result,
                    })
                    .await;
            });
            *current = Some((attempt, handle));
        }
        Command::CancelActivation { attempt, target } => {
            if let Some((current_attempt, handle)) = current.take() {
                if current_attempt == attempt {
                    handle.abort();
                    let _ = handle.await;
                } else {
                    *current = Some((current_attempt, handle));
                }
            }
            let result = backend.cancel(&target).await;
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::Cancel,
                    result,
                },
            )
            .await;
        }
        Command::Disconnect { target } => {
            let result = backend.deactivate(&target).await;
            let ok = result.is_ok();
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::Disconnect,
                    result,
                },
            )
            .await;
            if ok {
                refreshed = refresh(backend, event_tx).await;
            }
        }
        Command::ToggleWifi { enabled } => {
            let result = backend.set_wifi_enabled(enabled).await;
            let ok = result.is_ok();
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::ToggleWifi,
                    result,
                },
            )
            .await;
            if ok {
                refreshed = refresh(backend, event_tx).await;
            }
        }
        Command::ToggleAutoconnect { uuid, enabled } => {
            let result = backend.set_autoconnect(uuid, enabled).await;
            let ok = result.is_ok();
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::ToggleAutoconnect,
                    result,
                },
            )
            .await;
            if ok {
                refreshed = refresh(backend, event_tx).await;
            }
        }
        Command::Rename { uuid, name } => {
            let result = backend.rename(uuid, &name).await;
            let ok = result.is_ok();
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::Rename,
                    result,
                },
            )
            .await;
            if ok {
                refreshed = refresh(backend, event_tx).await;
            }
        }
        Command::LoadProfile { uuid } => {
            let result = backend.profile_settings(uuid).await;
            send(event_tx, BackendEvent::ProfileLoaded { uuid, result }).await;
        }
        Command::LoadImport { path } => {
            let file_name = path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            let result = read_import_file(&path);
            send(event_tx, BackendEvent::ImportLoaded { file_name, result }).await;
        }
        Command::ImportOpenVpn { path } => {
            let result = backend.import_openvpn(&path).await;
            send(event_tx, BackendEvent::ImportResult { result }).await;
        }
        Command::UpdateProfile { uuid, map, wallet } => {
            let name = crate::nm::profile::parse(&map).settings.connection.id;
            let result = backend.update_profile(uuid, map).await;
            let ok = result.is_ok();
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::UpdateProfile { name: name.clone() },
                    result,
                },
            )
            .await;
            if ok {
                match wallet {
                    WalletChange::Store(psk) => {
                        if let Err(error) = store.store_psk(uuid, &name, &psk).await {
                            send(
                                event_tx,
                                BackendEvent::WalletProblem {
                                    message: format!("could not save password to wallet: {error}"),
                                    unavailable: false,
                                },
                            )
                            .await;
                        }
                    }
                    WalletChange::Delete => {
                        if let Err(error) = store.delete(uuid).await {
                            send(
                                event_tx,
                                BackendEvent::WalletProblem {
                                    message: format!(
                                        "could not delete password from wallet: {error}"
                                    ),
                                    unavailable: false,
                                },
                            )
                            .await;
                        }
                    }
                    WalletChange::None => {}
                }
                refreshed = refresh(backend, event_tx).await;
            }
        }
        Command::AddProfile {
            map,
            wallet,
            connect,
        } => {
            let parsed = crate::nm::profile::parse(&map).settings;
            let name = parsed.connection.id.clone();
            let template_uuid = parsed.connection.uuid;
            let result = backend.add_profile(map).await;
            let ok = result.is_ok();
            let uuid = result.as_ref().copied().unwrap_or(template_uuid);
            let result = result.map(|_| ());
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::AddProfile {
                        name: name.clone(),
                        uuid,
                        connect,
                    },
                    result,
                },
            )
            .await;
            if ok {
                // A wallet password is stored under the template's UUID, which
                // is the new profile's `connection.uuid`.
                if let WalletChange::Store(psk) = wallet
                    && let Err(error) = store.store_psk(uuid, &name, &psk).await
                {
                    send(
                        event_tx,
                        BackendEvent::WalletProblem {
                            message: format!("could not save password to wallet: {error}"),
                            unavailable: false,
                        },
                    )
                    .await;
                }
                refreshed = refresh(backend, event_tx).await;
            }
        }
        Command::Forget { target } => {
            let result = backend.forget(&target).await;
            let ok = result.is_ok();
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::Forget,
                    result,
                },
            )
            .await;
            if ok {
                // The profile is gone from NetworkManager, so any PSK nmrui
                // stored (or read) for it is stale.
                if let Some(uuid) = target.uuid()
                    && let Err(error) = store.delete(uuid).await
                {
                    send(
                        event_tx,
                        BackendEvent::WalletProblem {
                            message: format!("could not delete password from wallet: {error}"),
                            unavailable: false,
                        },
                    )
                    .await;
                }
                refreshed = refresh(backend, event_tx).await;
            }
        }
        Command::AnswerSecret { request, answer } => {
            forward(agent_tx, request, AgentReply::Answer(request, answer)).await;
        }
        Command::CommitSecret { request } => {
            forward(agent_tx, request, AgentReply::Commit(request)).await;
        }
        Command::DiscardSecret { request } => {
            forward(agent_tx, request, AgentReply::Discard(request)).await;
        }
    }
    refreshed
}

/// Read a candidate import file into a zeroizing string.
///
/// The read is capped at 1 MiB + 1 so an oversized file is rejected without
/// pulling it into memory. Any buffer that will not become the returned
/// secret is wiped first, because a wg-quick file contains private keys.
fn read_import_file(path: &Path) -> Result<Secret, AppError> {
    let file = File::open(path)
        .map_err(|error| AppError::Message(format!("cannot read {}: {error}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(MAX_IMPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            bytes.zeroize();
            AppError::Message(format!("cannot read {}: {error}", path.display()))
        })?;
    if bytes.len() as u64 > MAX_IMPORT_BYTES {
        bytes.zeroize();
        return Err(AppError::Message(format!(
            "{} is larger than 1 MiB",
            path.display()
        )));
    }
    let text = String::from_utf8(bytes).map_err(|error| {
        let mut bytes = error.into_bytes();
        bytes.zeroize();
        AppError::Message(format!("{} is not valid UTF-8", path.display()))
    })?;
    Ok(Secret::new(text))
}

/// Hand a reply to the secret agent glue; without a running agent it is dropped.
async fn forward(
    agent_tx: &mpsc::Sender<AgentReply>,
    request: crate::action::SecretRequestId,
    reply: AgentReply,
) {
    if agent_tx.send(reply).await.is_err() {
        tracing::debug!(
            request = request.get(),
            "secret agent is not running; dropping reply"
        );
    }
}

/// Fetch and send a snapshot. Returns whether one was produced.
async fn refresh<B: NetworkBackend>(
    backend: &Arc<B>,
    event_tx: &mpsc::Sender<BackendEvent>,
) -> bool {
    match backend.snapshot().await {
        Ok(snapshot) => {
            send(event_tx, BackendEvent::Snapshot(Box::new(snapshot))).await;
            true
        }
        Err(error) => {
            send(
                event_tx,
                BackendEvent::OperationResult {
                    operation: Operation::Refresh,
                    result: Err(error),
                },
            )
            .await;
            false
        }
    }
}

fn spawn_monitor<B: NetworkBackend>(backend: Arc<B>, nudge_tx: mpsc::UnboundedSender<()>) {
    tokio::spawn(async move {
        match backend.events().await {
            Ok(mut stream) => {
                while stream.next().await.is_some() {
                    if nudge_tx.send(()).is_err() {
                        break;
                    }
                }
            }
            Err(error) => {
                tracing::debug!(%error, "cannot subscribe to NetworkManager events");
            }
        }
    });
}

async fn send(event_tx: &mpsc::Sender<BackendEvent>, event: BackendEvent) {
    if event_tx.send(event).await.is_err() {
        tracing::debug!("UI event channel closed");
    }
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn assert_send<T: Send>() {}
    assert_send::<AppError>();
}
