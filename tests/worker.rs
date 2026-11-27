//! Worker tests against a controllable fake backend.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures::stream;
use nmrs::raw::zvariant::{OwnedValue, Str};
use nmrui::{
    action::{
        AgentReply, BackendEvent, Command, Operation, Secret, SecretAnswer, SecretRequestId,
        WalletChange,
    },
    nm::worker,
    nm::{
        AppError, BackendEvents, NetworkBackend, RawSettings, SecurityKind, Snapshot, Target,
        secrets::{FakeMode, FakeStore, SecretStore},
    },
    state::connect::AttemptId,
};
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Clone, Copy)]
enum Mode {
    Fail,
    Hang,
}

struct FakeBackend {
    mode: Mode,
    started: mpsc::UnboundedSender<()>,
    deactivations: AtomicUsize,
    snapshots: AtomicUsize,
    update_fails: AtomicBool,
    add_fails: AtomicBool,
    adds: Mutex<Vec<RawSettings>>,
    imports: Mutex<Vec<PathBuf>>,
    nudges: Mutex<Option<mpsc::UnboundedReceiver<()>>>,
    ready: Mutex<Option<mpsc::UnboundedSender<()>>>,
}

impl FakeBackend {
    fn new(mode: Mode) -> (Arc<Self>, mpsc::UnboundedReceiver<()>) {
        let (started, started_rx) = mpsc::unbounded_channel();
        let backend = Arc::new(Self {
            mode,
            started,
            deactivations: AtomicUsize::new(0),
            snapshots: AtomicUsize::new(0),
            update_fails: AtomicBool::new(false),
            add_fails: AtomicBool::new(false),
            adds: Mutex::new(Vec::new()),
            imports: Mutex::new(Vec::new()),
            nudges: Mutex::new(None),
            ready: Mutex::new(None),
        });
        (backend, started_rx)
    }

    /// A backend whose event stream can be nudged by the test.
    #[allow(clippy::type_complexity)]
    fn new_nudgeable(
        mode: Mode,
    ) -> (
        Arc<Self>,
        mpsc::UnboundedReceiver<()>,
        mpsc::UnboundedSender<()>,
        mpsc::UnboundedReceiver<()>,
    ) {
        let (started, started_rx) = mpsc::unbounded_channel();
        let (nudge_tx, nudge_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = mpsc::unbounded_channel();
        let backend = Arc::new(Self {
            mode,
            started,
            deactivations: AtomicUsize::new(0),
            snapshots: AtomicUsize::new(0),
            update_fails: AtomicBool::new(false),
            add_fails: AtomicBool::new(false),
            adds: Mutex::new(Vec::new()),
            imports: Mutex::new(Vec::new()),
            nudges: Mutex::new(Some(nudge_rx)),
            ready: Mutex::new(Some(ready_tx)),
        });
        (backend, started_rx, nudge_tx, ready_rx)
    }

    fn fail_updates(&self) {
        self.update_fails.store(true, Ordering::SeqCst);
    }

    fn fail_adds(&self) {
        self.add_fails.store(true, Ordering::SeqCst);
    }

    /// Every map passed to `add_profile`, in order.
    fn added(&self) -> Vec<RawSettings> {
        self.adds.lock().expect("adds lock").clone()
    }

    /// Every path passed to `import_openvpn`, in order.
    fn imported(&self) -> Vec<PathBuf> {
        self.imports.lock().expect("imports lock").clone()
    }

    /// How many full snapshots have been built.
    fn snapshots(&self) -> usize {
        self.snapshots.load(Ordering::SeqCst)
    }
}

impl NetworkBackend for FakeBackend {
    async fn snapshot(&self) -> Result<Snapshot, AppError> {
        self.snapshots.fetch_add(1, Ordering::SeqCst);
        Ok(Snapshot::default())
    }

    async fn scan(&self) -> Result<(), AppError> {
        Ok(())
    }

    async fn activate(&self, _target: &Target, _secret: Option<&str>) -> Result<(), AppError> {
        self.started.send(()).expect("test receiver");
        match self.mode {
            Mode::Fail => Err(AppError::AuthFailed),
            Mode::Hang => std::future::pending().await,
        }
    }

    async fn deactivate(&self, _target: &Target) -> Result<(), AppError> {
        self.deactivations.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn set_wifi_enabled(&self, _enabled: bool) -> Result<(), AppError> {
        Ok(())
    }

    async fn set_autoconnect(&self, _uuid: uuid::Uuid, _enabled: bool) -> Result<(), AppError> {
        Ok(())
    }

    async fn rename(&self, _uuid: uuid::Uuid, _name: &str) -> Result<(), AppError> {
        Ok(())
    }

    async fn forget(&self, _target: &Target) -> Result<(), AppError> {
        Ok(())
    }

    async fn profile_settings(&self, _uuid: uuid::Uuid) -> Result<RawSettings, AppError> {
        Ok(RawSettings::new())
    }

    async fn import_openvpn(&self, path: &std::path::Path) -> Result<Uuid, AppError> {
        self.imports
            .lock()
            .expect("imports lock")
            .push(path.to_owned());
        Ok(Uuid::from_u128(0x40d495b3_72b5_4cb8_8cd6_4004f9b95c21))
    }

    async fn update_profile(
        &self,
        _uuid: uuid::Uuid,
        _settings: RawSettings,
    ) -> Result<(), AppError> {
        if self.update_fails.load(Ordering::SeqCst) {
            Err(AppError::Message("update refused".into()))
        } else {
            Ok(())
        }
    }

    async fn add_profile(&self, settings: RawSettings) -> Result<Uuid, AppError> {
        let uuid = nmrui::nm::profile::parse(&settings)
            .settings
            .connection
            .uuid;
        self.adds.lock().expect("adds lock").push(settings);
        if self.add_fails.load(Ordering::SeqCst) {
            Err(AppError::Message("add refused".into()))
        } else {
            Ok(uuid)
        }
    }

    async fn events(&self) -> Result<BackendEvents, AppError> {
        if let Some(ready) = self.ready.lock().expect("ready lock").take() {
            let _ = ready.send(());
        }
        let Some(mut nudges) = self.nudges.lock().expect("nudge lock").take() else {
            return Ok(Box::pin(stream::pending()));
        };
        Ok(Box::pin(stream::poll_fn(move |context| {
            nudges.poll_recv(context)
        })))
    }
}

fn target() -> Target {
    Target::Wifi {
        ssid: "test".into(),
        security: SecurityKind::Wpa2,
        interface: Some("wlan0".into()),
        hidden: false,
    }
}

struct Harness {
    commands: mpsc::Sender<Command>,
    events: mpsc::Receiver<BackendEvent>,
    agent_replies: mpsc::Receiver<AgentReply>,
    store: Arc<FakeStore>,
    worker: tokio::task::JoinHandle<()>,
}

impl Harness {
    fn start(backend: Arc<FakeBackend>) -> Self {
        Self::start_with_store(backend, Arc::new(FakeStore::new()))
    }

    fn start_with_store(backend: Arc<FakeBackend>, store: Arc<FakeStore>) -> Self {
        let (commands, command_rx) = mpsc::channel(8);
        let (event_tx, events) = mpsc::channel(8);
        let (agent_tx, agent_replies) = mpsc::channel(8);
        let worker = tokio::spawn(worker::run(
            backend,
            command_rx,
            event_tx,
            agent_tx,
            Arc::clone(&store) as Arc<dyn SecretStore>,
        ));
        Self {
            commands,
            events,
            agent_replies,
            store,
            worker,
        }
    }

    async fn command(&self, command: Command) {
        self.commands.send(command).await.expect("worker alive");
    }

    async fn agent_reply(&mut self) -> AgentReply {
        tokio::time::timeout(Duration::from_secs(5), self.agent_replies.recv())
            .await
            .expect("agent reply timeout")
            .expect("agent reply")
    }

    async fn event(&mut self) -> BackendEvent {
        tokio::time::timeout(Duration::from_secs(5), self.events.recv())
            .await
            .expect("worker event timeout")
            .expect("worker event")
    }

    async fn shutdown(self) {
        drop(self.commands);
        tokio::time::timeout(Duration::from_secs(5), self.worker)
            .await
            .expect("worker shutdown timeout")
            .expect("worker task");
    }
}

#[tokio::test]
async fn activation_failure_round_trips_attempt_and_target() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(backend);
    let target = target();

    harness
        .command(Command::Activate {
            attempt: AttemptId::new(7),
            target: target.clone(),
            secret: Some(nmrui::action::Secret::new("wrong".into())),
        })
        .await;

    match harness.event().await {
        BackendEvent::ActivationResult {
            attempt,
            target: returned,
            result,
        } => {
            assert_eq!(attempt.get(), 7);
            assert_eq!(returned, target);
            assert_eq!(result, Err(AppError::AuthFailed));
        }
        _ => panic!("expected ActivationResult"),
    }

    harness.shutdown().await;
}

#[tokio::test]
async fn cancel_aborts_in_flight_activation_and_deactivates() {
    let (backend, mut started) = FakeBackend::new(Mode::Hang);
    let mut harness = Harness::start(Arc::clone(&backend));
    let target = target();

    harness
        .command(Command::Activate {
            attempt: AttemptId::new(1),
            target: target.clone(),
            secret: None,
        })
        .await;
    tokio::time::timeout(Duration::from_secs(5), started.recv())
        .await
        .expect("activation should start")
        .expect("start signal");

    harness
        .command(Command::CancelActivation {
            attempt: AttemptId::new(1),
            target,
        })
        .await;

    match harness.event().await {
        BackendEvent::OperationResult { operation, result } => {
            assert_eq!(operation, Operation::Cancel);
            assert_eq!(result, Ok(()));
        }
        _ => panic!("expected cancel OperationResult"),
    }

    // The aborted child task must not report a late activation result.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), harness.events.recv())
            .await
            .is_err(),
        "aborted activation leaked an event"
    );
    assert_eq!(backend.deactivations.load(Ordering::SeqCst), 1);

    harness.shutdown().await;
}

#[tokio::test]
async fn cancel_is_responsive_while_refresh_is_debounced() {
    let (backend, mut started, nudges, mut ready) = FakeBackend::new_nudgeable(Mode::Hang);
    let mut harness = Harness::start(Arc::clone(&backend));
    tokio::time::timeout(Duration::from_secs(5), ready.recv())
        .await
        .expect("monitor should subscribe")
        .expect("ready signal");

    let target = target();
    harness
        .command(Command::Activate {
            attempt: AttemptId::new(1),
            target: target.clone(),
            secret: None,
        })
        .await;
    tokio::time::timeout(Duration::from_secs(5), started.recv())
        .await
        .expect("activation should start")
        .expect("start signal");

    // Start a refresh debounce, then make sure the worker is waiting on the
    // deadline before asking it to cancel.
    nudges.send(()).expect("monitor alive");
    tokio::time::sleep(Duration::from_millis(150)).await;

    harness
        .command(Command::CancelActivation {
            attempt: AttemptId::new(1),
            target,
        })
        .await;

    // The old implementation slept for 500 ms inside the nudge arm, so this
    // would time out. A select! deadline keeps commands responsive.
    let event = tokio::time::timeout(Duration::from_millis(300), harness.event())
        .await
        .expect("cancel blocked behind the refresh debounce");
    match event {
        BackendEvent::OperationResult { operation, result } => {
            assert_eq!(operation, Operation::Cancel);
            assert_eq!(result, Ok(()));
        }
        _ => panic!("expected cancel OperationResult"),
    }

    drop(nudges);
    harness.shutdown().await;
}

#[tokio::test]
async fn nudges_and_a_refresh_all_coalesce_into_one_snapshot() {
    let (backend, _started, nudges, mut ready) = FakeBackend::new_nudgeable(Mode::Fail);
    let mut harness = Harness::start(Arc::clone(&backend));
    tokio::time::timeout(Duration::from_secs(5), ready.recv())
        .await
        .expect("monitor should subscribe")
        .expect("ready signal");

    nudges.send(()).expect("monitor alive");
    nudges.send(()).expect("monitor alive");
    // Let the worker receive both nudges before the command, so this test
    // exercises "command after the nudges".
    tokio::time::sleep(Duration::from_millis(100)).await;
    harness.command(Command::RefreshAll).await;

    match harness.event().await {
        BackendEvent::Snapshot(_) => {}
        _ => panic!("expected a snapshot"),
    }

    // The command refresh covers the pending nudge, so no second snapshot may
    // follow when the nudge debounce would have fired.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(backend.snapshots(), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), harness.events.recv())
            .await
            .is_err(),
        "coalesced refresh leaked an extra event"
    );

    drop(nudges);
    harness.shutdown().await;
}

#[tokio::test]
async fn a_nudge_after_a_command_refresh_still_refreshes() {
    let (backend, _started, nudges, mut ready) = FakeBackend::new_nudgeable(Mode::Fail);
    let mut harness = Harness::start(Arc::clone(&backend));
    tokio::time::timeout(Duration::from_secs(5), ready.recv())
        .await
        .expect("monitor should subscribe")
        .expect("ready signal");

    harness.command(Command::RefreshAll).await;
    match harness.event().await {
        BackendEvent::Snapshot(_) => {}
        _ => panic!("expected the command snapshot"),
    }
    assert_eq!(backend.snapshots(), 1);

    // This change may not be in the snapshot above even though it arrived
    // within the coalescing window, so it must still schedule a refresh.
    nudges.send(()).expect("monitor alive");
    match harness.event().await {
        BackendEvent::Snapshot(_) => {}
        _ => panic!("expected the nudge snapshot"),
    }
    assert_eq!(backend.snapshots(), 2);

    drop(nudges);
    harness.shutdown().await;
}

#[tokio::test]
async fn a_mutating_command_refreshes_even_right_after_another_snapshot() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(Arc::clone(&backend));

    harness.command(Command::RefreshAll).await;
    match harness.event().await {
        BackendEvent::Snapshot(_) => {}
        _ => panic!("expected the first snapshot"),
    }
    assert_eq!(backend.snapshots(), 1);

    harness
        .command(Command::Forget {
            target: Target::Profile {
                uuid: Uuid::from_u128(9),
                interface: None,
            },
        })
        .await;

    match harness.event().await {
        BackendEvent::OperationResult { operation, result } => {
            assert_eq!(operation, Operation::Forget);
            assert_eq!(result, Ok(()));
        }
        _ => panic!("expected a Forget OperationResult"),
    }
    match harness.event().await {
        BackendEvent::Snapshot(_) => {}
        _ => panic!("expected the refresh after the mutation"),
    }
    assert_eq!(backend.snapshots(), 2);

    harness.shutdown().await;
}

#[tokio::test]
async fn answer_secret_is_forwarded_to_the_agent() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(backend);

    harness
        .command(Command::AnswerSecret {
            request: SecretRequestId::new(3),
            answer: SecretAnswer::Cancel,
        })
        .await;

    let AgentReply::Answer(request, answer) = harness.agent_reply().await else {
        panic!("expected an answer");
    };
    assert_eq!(request.get(), 3);
    assert!(matches!(answer, SecretAnswer::Cancel));

    harness
        .command(Command::CommitSecret {
            request: SecretRequestId::new(3),
        })
        .await;
    assert!(matches!(
        harness.agent_reply().await,
        AgentReply::Commit(request) if request.get() == 3
    ));
    harness
        .command(Command::DiscardSecret {
            request: SecretRequestId::new(4),
        })
        .await;
    assert!(matches!(
        harness.agent_reply().await,
        AgentReply::Discard(request) if request.get() == 4
    ));

    harness.shutdown().await;
}

#[tokio::test]
async fn forget_deletes_the_stored_password() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(backend);
    let uuid = uuid::Uuid::from_u128(9);

    harness
        .command(Command::Forget {
            target: Target::Profile {
                uuid,
                interface: None,
            },
        })
        .await;

    match harness.event().await {
        BackendEvent::OperationResult { operation, result } => {
            assert_eq!(operation, Operation::Forget);
            assert_eq!(result, Ok(()));
        }
        _ => panic!("expected forget OperationResult"),
    }
    // The refresh snapshot follows the delete.
    let _ = harness.event().await;
    assert_eq!(harness.store.deleted(), vec![uuid]);

    harness.shutdown().await;
}

fn profile_map(id: &str) -> RawSettings {
    let mut connection = HashMap::new();
    connection.insert("id".to_owned(), OwnedValue::from(Str::from(id)));
    let mut map = RawSettings::new();
    map.insert("connection".to_owned(), connection);
    map
}

async fn expect_update_result(harness: &mut Harness) {
    match harness.event().await {
        BackendEvent::OperationResult { operation, result } => {
            assert!(matches!(operation, Operation::UpdateProfile { .. }));
            assert_eq!(result, Ok(()));
        }
        _ => panic!("expected UpdateProfile OperationResult"),
    }
}

#[tokio::test]
async fn update_profile_stores_a_wallet_password_after_success() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(backend);
    let uuid = Uuid::from_u128(42);

    harness
        .command(Command::UpdateProfile {
            uuid,
            map: profile_map("home"),
            wallet: WalletChange::Store(Secret::new("hunter2!!".into())),
        })
        .await;

    expect_update_result(&mut harness).await;
    // The refresh snapshot follows the wallet write.
    let _ = harness.event().await;
    assert_eq!(
        harness.store.stored(),
        vec![(uuid, "home".to_owned(), "hunter2!!".to_owned())]
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn update_profile_deletes_the_wallet_password_after_success() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(backend);
    let uuid = Uuid::from_u128(43);

    harness
        .command(Command::UpdateProfile {
            uuid,
            map: profile_map("home"),
            wallet: WalletChange::Delete,
        })
        .await;

    expect_update_result(&mut harness).await;
    let _ = harness.event().await;
    assert_eq!(harness.store.deleted(), vec![uuid]);
    assert!(harness.store.stored().is_empty());

    harness.shutdown().await;
}

#[tokio::test]
async fn a_failed_update_does_not_touch_the_wallet() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    backend.fail_updates();
    let mut harness = Harness::start(backend);
    let uuid = Uuid::from_u128(44);

    harness
        .command(Command::UpdateProfile {
            uuid,
            map: profile_map("home"),
            wallet: WalletChange::Store(Secret::new("hunter2!!".into())),
        })
        .await;

    match harness.event().await {
        BackendEvent::OperationResult { operation, result } => {
            assert!(matches!(operation, Operation::UpdateProfile { .. }));
            assert!(result.is_err());
        }
        _ => panic!("expected a failed UpdateProfile"),
    }
    assert!(harness.store.stored().is_empty());
    assert!(harness.store.deleted().is_empty());

    harness.shutdown().await;
}

#[tokio::test]
async fn a_wallet_failure_after_update_is_a_warning_toast() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let store = Arc::new(FakeStore::new());
    store.set_mode(FakeMode::Unavailable);
    let mut harness = Harness::start_with_store(backend, store);
    let uuid = Uuid::from_u128(45);

    harness
        .command(Command::UpdateProfile {
            uuid,
            map: profile_map("home"),
            wallet: WalletChange::Store(Secret::new("hunter2!!".into())),
        })
        .await;

    // The profile update itself still succeeds.
    expect_update_result(&mut harness).await;
    match harness.event().await {
        BackendEvent::WalletProblem {
            message,
            unavailable,
        } => {
            assert!(!unavailable);
            assert!(message.starts_with("could not save password to wallet"));
        }
        _ => panic!("expected a wallet warning"),
    }
    // The refresh snapshot still follows.
    let _ = harness.event().await;

    harness.shutdown().await;
}

/// A map with `connection.id` and `connection.uuid`, the way the create form
/// produces one.
fn add_profile_map(id: &str, uuid: Uuid) -> RawSettings {
    let mut connection = HashMap::new();
    connection.insert("id".to_owned(), OwnedValue::from(Str::from(id)));
    connection.insert(
        "uuid".to_owned(),
        OwnedValue::from(Str::from(uuid.to_string())),
    );
    let mut map = RawSettings::new();
    map.insert("connection".to_owned(), connection);
    map
}

#[tokio::test]
async fn add_profile_sends_the_map_then_stores_the_wallet_password() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(Arc::clone(&backend));
    let uuid = Uuid::from_u128(77);
    let map = add_profile_map("home", uuid);

    harness
        .command(Command::AddProfile {
            map: map.clone(),
            wallet: WalletChange::Store(Secret::new("hunter2!!".into())),
            connect: None,
        })
        .await;

    match harness.event().await {
        BackendEvent::OperationResult { operation, result } => {
            assert_eq!(
                operation,
                Operation::AddProfile {
                    name: "home".into(),
                    uuid,
                    connect: None,
                }
            );
            assert_eq!(result, Ok(()));
        }
        _ => panic!("expected an AddProfile OperationResult"),
    }
    // The refresh snapshot follows the wallet write.
    let _ = harness.event().await;
    assert_eq!(backend.added(), vec![map]);
    assert_eq!(
        harness.store.stored(),
        vec![(uuid, "home".to_owned(), "hunter2!!".to_owned())]
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn a_failed_add_does_not_touch_the_wallet() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    backend.fail_adds();
    let mut harness = Harness::start(Arc::clone(&backend));
    let uuid = Uuid::from_u128(78);

    harness
        .command(Command::AddProfile {
            map: add_profile_map("home", uuid),
            wallet: WalletChange::Store(Secret::new("hunter2!!".into())),
            connect: None,
        })
        .await;

    match harness.event().await {
        BackendEvent::OperationResult { operation, result } => {
            assert!(matches!(operation, Operation::AddProfile { .. }));
            assert!(result.is_err());
        }
        _ => panic!("expected a failed AddProfile"),
    }
    assert!(harness.store.stored().is_empty());

    harness.shutdown().await;
}

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Write `contents` to a uniquely named temporary file.
fn temp_file(name: &str, contents: &[u8]) -> (PathBuf, PathBuf) {
    let unique = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let directory = std::env::temp_dir().join(format!(
        "nmrui-worker-import-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).expect("temp dir");
    let path = directory.join(name);
    std::fs::write(&path, contents).expect("write temp file");
    (directory, path)
}

#[tokio::test]
async fn load_import_reads_a_file_into_a_secret() {
    let contents = "[Interface]\nPrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\n";
    let (directory, path) = temp_file("wg0.conf", contents.as_bytes());
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(backend);

    harness.command(Command::LoadImport { path }).await;

    match harness.event().await {
        BackendEvent::ImportLoaded { file_name, result } => {
            assert_eq!(file_name, "wg0.conf");
            assert_eq!(result.expect("read file").expose(), contents);
        }
        _ => panic!("expected ImportLoaded"),
    }

    std::fs::remove_dir_all(directory).expect("clean temp dir");
    harness.shutdown().await;
}

#[tokio::test]
async fn load_import_rejects_a_file_over_one_mib() {
    let contents = vec![b'a'; 1024 * 1024 + 1];
    let (directory, path) = temp_file("big.conf", &contents);
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(backend);

    harness.command(Command::LoadImport { path }).await;

    match harness.event().await {
        BackendEvent::ImportLoaded { file_name, result } => {
            assert_eq!(file_name, "big.conf");
            let error = result.expect_err("oversized file must fail");
            assert!(
                error.to_string().contains("larger than 1 MiB"),
                "unexpected error: {error}"
            );
        }
        _ => panic!("expected ImportLoaded"),
    }

    std::fs::remove_dir_all(directory).expect("clean temp dir");
    harness.shutdown().await;
}

#[tokio::test]
async fn load_import_reports_a_missing_file() {
    let unique = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "nmrui-worker-import-missing-{}-{unique}.conf",
        std::process::id()
    ));
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(backend);

    harness.command(Command::LoadImport { path }).await;

    match harness.event().await {
        BackendEvent::ImportLoaded { file_name, result } => {
            assert!(file_name.ends_with(".conf"));
            let error = result.expect_err("missing file must fail");
            assert!(
                error.to_string().contains("cannot read"),
                "unexpected error: {error}"
            );
        }
        _ => panic!("expected ImportLoaded"),
    }

    harness.shutdown().await;
}

#[tokio::test]
async fn import_openvpn_records_the_path_and_returns_the_uuid() {
    let (backend, _started) = FakeBackend::new(Mode::Fail);
    let mut harness = Harness::start(Arc::clone(&backend));
    let path = PathBuf::from("/tmp/ovpnfx.ovpn");

    harness
        .command(Command::ImportOpenVpn { path: path.clone() })
        .await;

    match harness.event().await {
        BackendEvent::ImportResult { result } => {
            assert_eq!(
                result,
                Ok(Uuid::from_u128(0x40d495b3_72b5_4cb8_8cd6_4004f9b95c21))
            );
        }
        _ => panic!("expected ImportResult"),
    }
    assert_eq!(backend.imported(), vec![path]);

    harness.shutdown().await;
}
