//! Worker tests against a controllable fake backend.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures::stream;
use nmru::{
    action::{AgentReply, BackendEvent, Command, Operation, SecretAnswer, SecretRequestId},
    nm::worker,
    nm::{
        AppError, BackendEvents, NetworkBackend, RawSettings, SecurityKind, Snapshot, Target,
        secrets::{FakeStore, SecretStore},
    },
    state::connect::AttemptId,
};
use tokio::sync::mpsc;

#[derive(Clone, Copy)]
enum Mode {
    Fail,
    Hang,
}

struct FakeBackend {
    mode: Mode,
    started: mpsc::UnboundedSender<()>,
    deactivations: AtomicUsize,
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
            nudges: Mutex::new(Some(nudge_rx)),
            ready: Mutex::new(Some(ready_tx)),
        });
        (backend, started_rx, nudge_tx, ready_rx)
    }
}

impl NetworkBackend for FakeBackend {
    async fn snapshot(&self) -> Result<Snapshot, AppError> {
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

    async fn update_profile(
        &self,
        _uuid: uuid::Uuid,
        _settings: RawSettings,
    ) -> Result<(), AppError> {
        Ok(())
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
            secret: Some(nmru::action::Secret::new("wrong".into())),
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
