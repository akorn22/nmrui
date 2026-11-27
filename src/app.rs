//! The application reducer: owns UI state and turns actions/events into
//! commands for the NetworkManager worker.

use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use crate::action::{
    Action, BackendEvent, Command, ControlFlow, Operation, SecretAnswer, SecretKind,
    SecretRequestId,
};
use crate::config::Config;
use crate::nm::{
    AppError, Device, DeviceKind, RawSettings, SavedKind, SavedProfile, Snapshot, Target,
    VpnProfile, WifiNetwork, profile, wgquick,
};
use crate::state::connect::{AttemptId, ConnectFlow, Flow, Remember, RetryOutcome, RetryPlan};
use crate::state::data::NetworkData;
use crate::state::form::{EditorStyle, Existing, FieldKey, New, ProfileEditor};
use crate::state::mode::{
    Browse, Chooser, ConfirmForget, ConnectionEditor, Details, EditorSubmission, Filter, Help,
    ImportPath, Mode,
};
use crate::state::nav::{Nav, Pane, Tab};
use crate::state::scan::{SCAN_COOLDOWN, ScanState};
use crate::ui::layout::{self, DetailsPlacement};
use crate::ui::toasts::{MAX_TOASTS, ToastId, ToastLevel, Toasts};
use ratatui::layout::Rect;
use tui_input::InputRequest;
use uuid::Uuid;

/// Result of dispatching one action.
pub struct Dispatch {
    pub commands: Vec<Command>,
    pub control: ControlFlow,
}

/// Result of advancing application timers.
pub struct Tick {
    pub commands: Vec<Command>,
    /// Whether something the UI renders from time has changed.
    pub redraw: bool,
}

/// Filtered row indices for each tab, rebuilt only when the underlying data or
/// the filter text changes.
#[derive(Debug, Default)]
struct VisibleIndices {
    key: Option<(u64, Option<String>)>,
    networks: Vec<usize>,
    ethernet: Vec<usize>,
    vpns: Vec<usize>,
    saved: Vec<usize>,
}

impl VisibleIndices {
    fn matches(&self, revision: u64, filter: Option<&str>) -> bool {
        self.key
            .as_ref()
            .is_some_and(|(cached_revision, cached_filter)| {
                *cached_revision == revision && cached_filter.as_deref() == filter
            })
    }

    fn rebuild(&mut self, data: &NetworkData, filter: Option<&str>, revision: u64) {
        let query = filter.map(str::to_lowercase);
        let query = query.as_deref();

        self.networks = data
            .networks
            .iter()
            .enumerate()
            .filter(|(_, network)| {
                matches_filter(
                    &format!(
                        "{} {} {}",
                        network.ssid,
                        network.security.label(),
                        network.interface
                    ),
                    query,
                )
            })
            .map(|(index, _)| index)
            .collect();
        self.ethernet = data
            .devices
            .iter()
            .enumerate()
            .filter(|(_, device)| device.kind == DeviceKind::Ethernet)
            .filter(|(_, device)| {
                matches_filter(
                    &format!("{} {}", device.interface, device.state.label()),
                    query,
                )
            })
            .map(|(index, _)| index)
            .collect();
        self.vpns = data
            .vpns
            .iter()
            .enumerate()
            .filter(|(_, vpn)| matches_filter(&format!("{} {}", vpn.id, vpn.provider), query))
            .map(|(index, _)| index)
            .collect();
        self.saved = data
            .saved
            .iter()
            .enumerate()
            .filter(|(_, profile)| {
                matches_filter(
                    &format!("{} {} {}", profile.id, profile.kind.label(), profile.uuid),
                    query,
                )
            })
            .map(|(index, _)| index)
            .collect();
        self.key = Some((revision, filter.map(str::to_owned)));
    }
}

/// Match a pre-lowercased query against a haystack, or accept everything when
/// there is no filter.
fn matches_filter(haystack: &str, query: Option<&str>) -> bool {
    query.is_none_or(|query| haystack.to_lowercase().contains(query))
}

/// Top-level application state.
pub struct App {
    data: NetworkData,
    /// Bumped whenever `data` is replaced, invalidating the filtered indices.
    data_revision: u64,
    visible: RefCell<VisibleIndices>,
    nav: Nav,
    mode: Mode,
    scan: ScanState,
    toasts: Toasts,
    confirm_forget: bool,
    /// Last known terminal size, in cells. `(0, 0)` until the first resize.
    viewport: (u16, u16),
    scan_interval: Duration,
    last_scan: Option<Instant>,
    last_scan_label: String,
    last_refresh: Instant,
    next_attempt: u64,
    started: bool,
    /// Whether the wallet reported itself locked or unavailable this run.
    store_unavailable: bool,
    /// The profile whose settings are currently being loaded, if any.
    pending_profile: Option<Uuid>,
    /// The "Loading …" toast for the profile being loaded, if it is still shown.
    pending_profile_toast: Option<ToastId>,
    /// The browse state an imported file should return to once it is read.
    pending_import: Option<Browse>,
    /// The profile UUID produced by an `.ovpn` import, while it is loading.
    pending_imported: Option<Uuid>,
}

impl App {
    #[must_use]
    pub fn new(config: &Config) -> Self {
        let now = Instant::now();
        Self {
            data: NetworkData::default(),
            data_revision: 1,
            visible: RefCell::new(VisibleIndices::default()),
            nav: Nav::new(),
            mode: Mode::default(),
            scan: ScanState::Never,
            toasts: Toasts::default(),
            confirm_forget: config.behavior.confirm_forget,
            viewport: (0, 0),
            scan_interval: config.scan_interval(),
            last_scan: None,
            last_scan_label: ScanState::Never.label(now, None),
            last_refresh: now,
            next_attempt: 0,
            started: false,
            store_unavailable: false,
            pending_profile: None,
            pending_profile_toast: None,
            pending_import: None,
            pending_imported: None,
        }
    }

    /// Test/embedding constructor with preloaded data.
    #[must_use]
    pub fn with_data(data: NetworkData, config: &Config) -> Self {
        let mut app = Self::new(config);
        app.data = data;
        app.data_revision = app.data_revision.wrapping_add(1);
        app
    }

    #[must_use]
    pub fn data(&self) -> &NetworkData {
        &self.data
    }

    #[must_use]
    pub fn nav(&self) -> &Nav {
        &self.nav
    }

    #[must_use]
    pub fn mode(&self) -> &Mode {
        &self.mode
    }

    /// Mutable access to the active mode, for embedding and tests.
    pub fn mode_mut(&mut self) -> &mut Mode {
        &mut self.mode
    }

    /// Details to show inline, or `None` when the inline panel does not apply
    /// (nothing selected, or a modal is open).
    #[must_use]
    pub fn inline_details(&self) -> Option<(String, Vec<(String, String)>)> {
        if matches!(self.mode, Mode::Browse(_) | Mode::Filter(_)) {
            self.details_for_selection()
        } else {
            None
        }
    }

    /// Whether the inline details panel is visible at the stored viewport.
    ///
    /// This runs the same pure frame layout the renderer uses, so `Details`
    /// agrees with what is on screen.
    #[must_use]
    pub fn details_panel_visible(&self) -> bool {
        let (width, height) = self.viewport;
        matches!(
            layout::frame(self, Rect::new(0, 0, width, height)).map(|frame| frame.details),
            Some(DetailsPlacement::Side { .. } | DetailsPlacement::Stacked { .. })
        )
    }

    #[must_use]
    pub fn scan(&self) -> ScanState {
        self.scan
    }

    #[must_use]
    pub fn toasts(&self) -> &Toasts {
        &self.toasts
    }

    #[must_use]
    pub fn last_scan(&self) -> Option<Instant> {
        self.last_scan
    }

    #[must_use]
    pub fn scan_label(&self, now: Instant) -> String {
        self.scan.label(now, self.last_scan)
    }

    /// Startup command sent as soon as the worker is ready.
    #[must_use]
    pub fn startup_commands(&self) -> Vec<Command> {
        vec![Command::RefreshAll]
    }

    /// Advance timers. Returns periodic refresh commands when due and whether
    /// the screen needs to be redrawn.
    pub fn tick(&mut self, now: Instant) -> Tick {
        let had_toasts = !self.toasts.is_empty();
        self.toasts.tick(now);
        let scan_changed = self.scan.tick(now, self.last_scan);

        // The scan label shows elapsed or remaining seconds, so redraw when its
        // text changes rather than on every tick.
        let scan_label = self.scan.label(now, self.last_scan);
        let label_changed = self.last_scan_label != scan_label;
        self.last_scan_label = scan_label;

        let connecting = matches!(&self.mode, Mode::Connect(flow) if flow.is_in_flight());
        let scan_active = self.scan.is_in_flight() || self.scan.in_cooldown(now);
        let redraw = had_toasts || scan_changed || label_changed || connecting || scan_active;

        let commands = if now.duration_since(self.last_refresh) >= self.scan_interval {
            self.last_refresh = now;
            vec![Command::RefreshAll]
        } else {
            Vec::new()
        };
        Tick { commands, redraw }
    }

    /// Apply a worker event. Returns follow-up commands.
    pub fn handle_backend_event(&mut self, event: BackendEvent, now: Instant) -> Vec<Command> {
        match event {
            BackendEvent::Snapshot(snapshot) => self.apply_snapshot(*snapshot, now),
            BackendEvent::ActivationResult {
                attempt,
                target,
                result,
            } => self.apply_activation_result(attempt, target, result, now),
            BackendEvent::OperationResult { operation, result } => {
                self.apply_operation_result(operation, result, now)
            }
            BackendEvent::ProfileLoaded { uuid, result } => {
                self.apply_profile_loaded(uuid, result, now)
            }
            BackendEvent::ImportLoaded { file_name, result } => {
                self.apply_import_loaded(file_name, result, now)
            }
            BackendEvent::ImportResult { result } => self.apply_import_result(result, now),
            BackendEvent::SecretRequested {
                request,
                connection,
                kind,
            } => self.apply_secret_requested(request, connection, kind),
            BackendEvent::SecretRequestCancelled { request } => {
                self.apply_secret_cancelled(request)
            }
            BackendEvent::AgentError { message } => {
                self.toast(message, ToastLevel::Warning, now);
                Vec::new()
            }
            BackendEvent::WalletProblem {
                message,
                unavailable,
            } => {
                if unavailable {
                    self.store_unavailable = true;
                }
                self.toast(message, ToastLevel::Warning, now);
                Vec::new()
            }
        }
    }

    /// NetworkManager asked for a secret. If it belongs to nmrui's own in-flight
    /// attempt, open the agent prompt; otherwise refuse it so NM can ask
    /// another agent.
    fn apply_secret_requested(
        &mut self,
        request: SecretRequestId,
        connection: Uuid,
        kind: SecretKind,
    ) -> Vec<Command> {
        let mode = std::mem::replace(&mut self.mode, Mode::Browse(Browse::new()));
        let Mode::Connect(ConnectFlow::InFlight(in_flight)) = mode else {
            self.mode = mode;
            return vec![Command::AnswerSecret {
                request,
                answer: SecretAnswer::NoSecrets,
            }];
        };
        let is_ours = match (&kind, in_flight.target()) {
            (SecretKind::WifiPsk { ssid }, target) => {
                target_matches_request(target, connection, ssid)
            }
            (SecretKind::Vpn { .. }, Target::Vpn { uuid }) => *uuid == connection,
            (SecretKind::Vpn { .. }, _) => false,
        };
        if !is_ours {
            self.mode = Mode::Connect(ConnectFlow::InFlight(in_flight));
            return vec![Command::AnswerSecret {
                request,
                answer: SecretAnswer::NoSecrets,
            }];
        }
        let prompt = in_flight.prompt_for_secret(request, kind, self.remember_state());
        self.mode = Mode::Connect(ConnectFlow::AgentPassword(prompt));
        Vec::new()
    }

    /// The remember-toggle state for a freshly opened agent prompt.
    fn remember_state(&self) -> Remember {
        if self.store_unavailable {
            Remember::Unavailable
        } else {
            Remember::Available(true)
        }
    }

    /// NetworkManager aborted a request: close the matching prompt, if open.
    fn apply_secret_cancelled(&mut self, request: SecretRequestId) -> Vec<Command> {
        let mode = std::mem::replace(&mut self.mode, Mode::Browse(Browse::new()));
        let Mode::Connect(ConnectFlow::AgentPassword(flow)) = mode else {
            self.mode = mode;
            return Vec::new();
        };
        if flow.request() != request {
            self.mode = Mode::Connect(ConnectFlow::AgentPassword(flow));
            return Vec::new();
        }
        self.mode = Mode::Connect(ConnectFlow::InFlight(flow.cancelled()));
        Vec::new()
    }

    /// A saved profile's settings arrived: parse them and open the editor.
    fn apply_profile_loaded(
        &mut self,
        uuid: Uuid,
        result: Result<crate::nm::RawSettings, AppError>,
        now: Instant,
    ) -> Vec<Command> {
        if self.pending_profile != Some(uuid) {
            return Vec::new();
        }
        self.pending_profile = None;
        let imported = self.pending_imported.take() == Some(uuid);
        if let Some(id) = self.pending_profile_toast.take() {
            self.toasts.dismiss(id);
        }

        let raw = match result {
            Ok(raw) => raw,
            Err(error) => {
                self.toast(
                    format!("Could not load profile: {error}"),
                    ToastLevel::Error,
                    now,
                );
                return Vec::new();
            }
        };

        let parsed = profile::parse(&raw);
        if !parsed.warnings.is_empty() {
            self.toast(
                "Some profile settings could not be read; using defaults",
                ToastLevel::Warning,
                now,
            );
        }
        if imported {
            self.toast(
                format!("Imported {}", parsed.settings.connection.id),
                ToastLevel::Success,
                now,
            );
        }

        let mode = std::mem::replace(&mut self.mode, Mode::Browse(Browse::new()));
        self.mode = match mode {
            Mode::Browse(browse) => {
                let editor = if imported {
                    ProfileEditor::new_import(uuid, raw, parsed.settings, browse)
                } else {
                    ProfileEditor::new(uuid, raw, parsed.settings, browse)
                };
                Mode::ProfileEditor(editor)
            }
            other => other,
        };
        Vec::new()
    }

    /// An `.ovpn` import finished: load that profile into the editor for review.
    fn apply_import_result(
        &mut self,
        result: Result<Uuid, AppError>,
        now: Instant,
    ) -> Vec<Command> {
        let uuid = match result {
            Ok(uuid) => uuid,
            Err(error) => {
                self.toast(format!("Import failed: {error}"), ToastLevel::Error, now);
                return Vec::new();
            }
        };
        self.pending_profile = Some(uuid);
        self.pending_imported = Some(uuid);
        self.pending_profile_toast = Some(self.toast_with_id(
            "Loading imported profile…".to_owned(),
            ToastLevel::Info,
            now,
        ));
        vec![Command::LoadProfile { uuid }]
    }

    /// A wg-quick file arrived: parse it and open the prefilled WireGuard form.
    ///
    /// The file contents are a zeroizing `Secret` and are dropped (and wiped)
    /// as soon as the parser has seen them.
    fn apply_import_loaded(
        &mut self,
        file_name: String,
        result: Result<crate::action::Secret, AppError>,
        now: Instant,
    ) -> Vec<Command> {
        let Some(browse) = self.pending_import.take() else {
            return Vec::new();
        };
        let contents = match result {
            Ok(contents) => contents,
            Err(error) => {
                self.toast(format!("Import failed: {error}"), ToastLevel::Error, now);
                return Vec::new();
            }
        };

        if !has_extension(Path::new(&file_name), "conf") {
            self.toast(
                "Import failed: unsupported file type (expected .conf)",
                ToastLevel::Error,
                now,
            );
            return Vec::new();
        }

        match wgquick::parse(&file_name, contents.expose()) {
            Ok(import) => {
                self.mode = Mode::NewProfileEditor(ProfileEditor::from_wg_import(import, browse));
            }
            Err(error) => {
                self.toast(
                    format!("Import failed: {}", error.message),
                    ToastLevel::Error,
                    now,
                );
            }
        }
        Vec::new()
    }

    fn apply_snapshot(&mut self, snapshot: Snapshot, now: Instant) -> Vec<Command> {
        let first = !self.started;
        self.started = true;
        let was_scanning = self.scan.is_in_flight();
        self.data = NetworkData::from_snapshot(snapshot);
        self.data_revision = self.data_revision.wrapping_add(1);
        self.last_refresh = now;
        self.clamp_selection();

        if was_scanning {
            self.last_scan = Some(self.scan.finish(now));
        } else if first {
            self.scan = ScanState::Idle { last: now };
        }

        if first && self.data.radios.wifi_enabled && self.scan.begin(now) {
            return vec![Command::Scan];
        }
        Vec::new()
    }

    fn apply_activation_result(
        &mut self,
        attempt: AttemptId,
        target: Target,
        result: Result<(), AppError>,
        now: Instant,
    ) -> Vec<Command> {
        let mode = std::mem::replace(&mut self.mode, Mode::Browse(Browse::new()));
        let Mode::Connect(flow) = mode else {
            self.mode = mode;
            tracing::debug!(
                attempt = attempt.get(),
                target = %target.label(),
                "dropping activation result while not in connect mode"
            );
            return Vec::new();
        };

        if flow.attempt() != attempt {
            tracing::debug!(
                attempt = attempt.get(),
                current = flow.attempt().get(),
                "dropping stale activation result"
            );
            self.mode = Mode::Connect(flow);
            return Vec::new();
        }

        // An agent prompt can still be open when the attempt ends (nmrs's own
        // response timeout replies NoSecrets to NetworkManager without a
        // cancellation event). Close it and release the responder.
        let (in_flight, expired) = match flow {
            ConnectFlow::InFlight(in_flight) => (in_flight, None),
            ConnectFlow::AgentPassword(prompt) => {
                let request = prompt.request();
                (prompt.into_in_flight(), Some(request))
            }
            other => {
                tracing::debug!(
                    attempt = attempt.get(),
                    target = %target.label(),
                    "dropping activation result for a flow that is not in flight"
                );
                self.mode = Mode::Connect(other);
                return Vec::new();
            }
        };

        let mut commands = vec![Command::RefreshAll];
        if let Some(request) = expired {
            commands.push(Command::AnswerSecret {
                request,
                answer: SecretAnswer::NoSecrets,
            });
        }

        // A password typed at the agent prompt with "remember" on is saved only
        // now that the attempt is known to have worked, and dropped otherwise.
        if let Some(request) = in_flight.remembered() {
            commands.push(if result.is_ok() {
                Command::CommitSecret { request }
            } else {
                Command::DiscardSecret { request }
            });
        }

        match result {
            Ok(()) => {
                let name = in_flight.target().label();
                self.mode = in_flight.succeed();
                self.toast(format!("Connected to {name}"), ToastLevel::Success, now);
                commands
            }
            Err(error) => {
                let name = in_flight.target().label();
                let plan = self.retry_plan(in_flight.target(), &error);
                let auto_prompt = matches!(error, AppError::AuthFailed)
                    && matches!(&plan, RetryPlan::Password(_));
                let failed = in_flight.fail(error.clone(), plan);

                if auto_prompt {
                    // A saved Wi-Fi profile with a missing or wrong stored
                    // secret cannot activate by UUID again. Prompt for a fresh
                    // PSK; the retry updates only that secret in place, so the
                    // profile's IP, DNS, MAC and autoconnect settings survive.
                    let next = self.next_attempt();
                    let RetryOutcome::PromptPassword(prompt) = failed.retry(next) else {
                        unreachable!("password retry plan must prompt");
                    };
                    self.toast(
                        format!("Authentication failed for {name} — enter the password"),
                        ToastLevel::Error,
                        now,
                    );
                    self.mode = Mode::Connect(ConnectFlow::NeedPassword(prompt));
                    return commands;
                }

                let message = match &error {
                    AppError::AuthFailed => {
                        format!("Authentication failed for {name} — retry with the password")
                    }
                    other => format!("{name}: {other}"),
                };
                self.toast(message, ToastLevel::Error, now);
                self.mode = Mode::Connect(ConnectFlow::Failed(failed));
                commands
            }
        }
    }

    /// Decide how a failed attempt should be retried.
    ///
    /// A saved Wi-Fi profile only exposes its UUID, so a fresh password is
    /// sent as a [`Target::WifiProfile`]: the backend updates the profile's
    /// PSK in place and then activates it by UUID. No other settings are
    /// touched, and the security mode does not matter because SAE and WPA-PSK
    /// both store their passphrase in `802-11-wireless-security.psk`.
    ///
    /// A profile whose PSK is not stored (wallet/agent-owned or "ask every
    /// time") is retried silently: NetworkManager ignores any stored secret
    /// and asks the registered secret agent again, so writing a new PSK would
    /// be pointless and prompting up front would be wrong.
    fn retry_plan(&self, target: &Target, error: &AppError) -> RetryPlan {
        match target {
            // A hidden-network add that matched an existing saved Wi-Fi
            // profile has no fresh password yet. Only an authentication
            // failure means the stored secret is wrong, so prompt and update
            // only that profile's PSK. Any other error (a timeout, a missing
            // network, a backend error) retries the same hidden profile
            // silently, the way a saved profile does.
            Target::HiddenProfile {
                uuid, interface, ..
            } if matches!(error, AppError::AuthFailed) => {
                if self.saved_wifi_psk_not_stored(*uuid) {
                    RetryPlan::Silent
                } else {
                    RetryPlan::Password(Target::WifiProfile {
                        uuid: *uuid,
                        interface: interface.clone(),
                    })
                }
            }
            Target::Wifi { security, .. } if security.needs_password() => {
                RetryPlan::Password(target.clone())
            }
            // A retried saved profile that fails again must keep prompting,
            // not silently re-activate with the same rejected secret — unless
            // its secret is not stored, where re-activation asks the agent.
            Target::WifiProfile { uuid, .. } => {
                if self.saved_wifi_psk_not_stored(*uuid) {
                    RetryPlan::Silent
                } else {
                    RetryPlan::Password(target.clone())
                }
            }
            Target::Profile { uuid, interface } if matches!(error, AppError::AuthFailed) => {
                let Some(profile) = self.data.find_saved_uuid(*uuid) else {
                    return RetryPlan::Silent;
                };
                if !matches!(profile.kind, SavedKind::Wifi { .. }) {
                    return RetryPlan::Silent;
                }
                if profile.kind.wifi_psk_not_stored() {
                    return RetryPlan::Silent;
                }
                RetryPlan::Password(Target::WifiProfile {
                    uuid: *uuid,
                    interface: interface.clone(),
                })
            }
            _ => RetryPlan::Silent,
        }
    }

    /// Whether the saved profile `uuid` is a Wi-Fi profile whose PSK is not
    /// stored in the profile (wallet/agent-owned or "ask every time").
    fn saved_wifi_psk_not_stored(&self, uuid: Uuid) -> bool {
        self.data
            .find_saved_uuid(uuid)
            .is_some_and(|profile| profile.kind.wifi_psk_not_stored())
    }

    fn apply_operation_result(
        &mut self,
        operation: Operation,
        result: Result<(), AppError>,
        now: Instant,
    ) -> Vec<Command> {
        match operation {
            Operation::Scan => match result {
                Ok(()) => {
                    if self.scan.is_in_flight() {
                        self.last_scan = Some(self.scan.finish(now));
                    }
                }
                Err(error) => {
                    if let ScanState::InFlight { .. } = self.scan {
                        self.scan = ScanState::Idle {
                            last: self.last_scan.unwrap_or(now),
                        };
                    }
                    if matches!(error, AppError::ScanTooSoon) {
                        self.scan = ScanState::Cooldown {
                            until: now + SCAN_COOLDOWN,
                        };
                    }
                    self.toast(format!("Scan failed: {error}"), ToastLevel::Error, now);
                }
            },
            Operation::Refresh => {
                if let Err(error) = result {
                    self.toast(
                        format!("NetworkManager unavailable: {error}"),
                        ToastLevel::Error,
                        now,
                    );
                }
            }
            Operation::Disconnect => match result {
                Ok(()) => self.toast("Disconnected", ToastLevel::Success, now),
                Err(error) => self.toast(
                    format!("Disconnect failed: {error}"),
                    ToastLevel::Error,
                    now,
                ),
            },
            Operation::Forget => match result {
                Ok(()) => self.toast("Profile removed", ToastLevel::Success, now),
                Err(error) => self.toast(format!("Forget failed: {error}"), ToastLevel::Error, now),
            },
            Operation::ToggleWifi => match result {
                Ok(()) => self.toast("Wi-Fi radio toggled", ToastLevel::Info, now),
                Err(error) => self.toast(
                    format!("Wi-Fi toggle failed: {error}"),
                    ToastLevel::Error,
                    now,
                ),
            },
            Operation::ToggleAutoconnect => match result {
                Ok(()) => self.toast("Autoconnect updated", ToastLevel::Success, now),
                Err(error) => self.toast(
                    format!("Autoconnect update failed: {error}"),
                    ToastLevel::Error,
                    now,
                ),
            },
            Operation::Rename => match result {
                Ok(()) => self.toast("Profile renamed", ToastLevel::Success, now),
                Err(error) => self.toast(format!("Rename failed: {error}"), ToastLevel::Error, now),
            },
            Operation::UpdateProfile { name } => match result {
                Ok(()) => self.toast(format!("Saved {name}"), ToastLevel::Success, now),
                Err(error) => self.toast(format!("Save failed: {error}"), ToastLevel::Error, now),
            },
            Operation::AddProfile {
                name,
                uuid,
                connect,
            } => match result {
                Ok(()) => {
                    self.toast(format!("Created {name}"), ToastLevel::Success, now);
                    if let Some(connect) = connect {
                        let target = Target::WifiProfile {
                            uuid,
                            interface: connect.interface,
                        };
                        let attempt = self.next_attempt();
                        self.toast(format!("Connecting to {name}…"), ToastLevel::Info, now);
                        self.mode = Mode::Connect(ConnectFlow::InFlight(Flow::start(
                            target.clone(),
                            attempt,
                        )));
                        return vec![Command::Activate {
                            attempt,
                            target,
                            secret: None,
                        }];
                    }
                }
                Err(error) => self.toast(format!("Create failed: {error}"), ToastLevel::Error, now),
            },
            Operation::Cancel => {
                if let Err(error) = result {
                    self.toast(
                        format!("Cancel cleanup failed: {error}"),
                        ToastLevel::Warning,
                        now,
                    );
                }
            }
        }
        Vec::new()
    }

    fn toast(&mut self, text: impl Into<String>, level: ToastLevel, now: Instant) {
        self.toasts.push(text, level, now);
    }

    /// Queue a toast and return its id, for callers that may dismiss it later.
    fn toast_with_id(
        &mut self,
        text: impl Into<String>,
        level: ToastLevel,
        now: Instant,
    ) -> ToastId {
        self.toasts.push(text, level, now)
    }

    /// Show config and theme warnings as warning toasts after startup.
    ///
    /// The toast queue only holds [`MAX_TOASTS`] entries, so when there are
    /// more warnings the first few are kept and the rest point at the log.
    pub fn show_startup_warnings(&mut self, warnings: &[String], now: Instant) {
        let overflow = warnings.len() > MAX_TOASTS;
        let shown = if overflow {
            MAX_TOASTS - 1
        } else {
            warnings.len()
        };
        for warning in &warnings[..shown] {
            self.toast(warning.clone(), ToastLevel::Warning, now);
        }
        if overflow {
            self.toast("… more in the log", ToastLevel::Warning, now);
        }
    }

    fn next_attempt(&mut self) -> AttemptId {
        self.next_attempt = self.next_attempt.wrapping_add(1);
        AttemptId::new(self.next_attempt)
    }

    /// Dispatch a semantic action, replacing the mode in place.
    pub fn dispatch(&mut self, action: Action, now: Instant) -> Dispatch {
        if let Action::Resize { width, height } = &action {
            self.viewport = (*width, *height);
            return Dispatch {
                commands: Vec::new(),
                control: ControlFlow::Continue,
            };
        }

        if action == Action::Quit {
            return Dispatch {
                commands: Vec::new(),
                control: ControlFlow::Quit,
            };
        }

        let mode = std::mem::replace(&mut self.mode, Mode::Browse(Browse::new()));
        let mut commands = Vec::new();
        let mode = match mode {
            Mode::Browse(browse) => self.dispatch_browse(browse, action, now, &mut commands),
            Mode::Filter(filter) => self.dispatch_filter(filter, action, now),
            Mode::Connect(flow) => self.dispatch_connect(flow, action, now, &mut commands),
            Mode::ConfirmForget(confirm) => {
                self.dispatch_confirm(confirm, action, now, &mut commands)
            }
            Mode::Chooser(chooser) => self.dispatch_chooser(chooser, action),
            Mode::ImportPath(path) => self.dispatch_import_path(path, action, now, &mut commands),
            Mode::Editor(editor) => self.dispatch_editor(editor, action, now, &mut commands),
            Mode::ProfileEditor(editor) => {
                self.dispatch_profile_editor(editor, action, now, &mut commands)
            }
            Mode::NewProfileEditor(editor) => {
                self.dispatch_new_profile_editor(editor, action, now, &mut commands)
            }
            Mode::Details(details) => match action {
                Action::Escape => details.close(),
                _ => Mode::Details(details),
            },
            Mode::Help(help) => match action {
                Action::Escape => help.close(),
                _ => Mode::Help(help),
            },
        };
        self.mode = mode;
        self.clamp_selection();
        Dispatch {
            commands,
            control: ControlFlow::Continue,
        }
    }

    fn dispatch_browse(
        &mut self,
        browse: Browse,
        action: Action,
        now: Instant,
        commands: &mut Vec<Command>,
    ) -> Mode {
        let len = if self.nav.pane() == Pane::Devices {
            self.visible_devices().len()
        } else {
            self.current_list_len()
        };

        match action {
            Action::Move(delta) => self.nav.move_selection(delta, len),
            Action::Top => self.nav.top(),
            Action::Bottom => self.nav.bottom(len),
            Action::HalfPage(direction) => self.nav.move_half_page(direction, len),
            Action::SwitchPane => {
                self.nav.switch_pane();
                let len = if self.nav.pane() == Pane::Devices {
                    self.visible_devices().len()
                } else {
                    self.current_list_len()
                };
                self.nav.clamp(len);
            }
            Action::SwitchTab(delta) => {
                self.nav.switch_tab(delta);
                self.clamp_selection();
                return Mode::Browse(browse.clear_filter());
            }
            Action::SetTab(index) => {
                self.nav.activate_tab(Tab::from_index(index));
                self.clamp_selection();
                return Mode::Browse(browse.clear_filter());
            }
            Action::Enter => {
                if self.nav.pane() == Pane::Devices {
                    if let Some(device) = self.selected_device() {
                        let tab = match device.kind {
                            DeviceKind::Wifi => Tab::Wifi,
                            DeviceKind::Ethernet => Tab::Ethernet,
                            DeviceKind::Vpn => Tab::Vpn,
                            DeviceKind::Other => Tab::Saved,
                        };
                        self.nav.activate_tab(tab);
                        self.clamp_selection();
                    }
                } else {
                    return self.begin_connect(browse, now, commands);
                }
            }
            Action::Disconnect => {
                if let Some(target) = self.selected_disconnect_target() {
                    let name = target.label();
                    commands.push(Command::Disconnect { target });
                    self.toast(format!("Disconnecting {name}…"), ToastLevel::Info, now);
                } else {
                    self.toast("Selected item is not connected", ToastLevel::Warning, now);
                }
            }
            Action::Forget => {
                if let Some((target, name)) = self.selected_forget_target() {
                    if self.confirm_forget {
                        return Mode::ConfirmForget(ConfirmForget::new(target, name, browse));
                    }
                    commands.push(Command::Forget { target });
                    self.toast(format!("Forgetting {name}…"), ToastLevel::Info, now);
                } else {
                    self.toast(
                        "Selected item is not a saved profile",
                        ToastLevel::Warning,
                        now,
                    );
                }
            }
            Action::ToggleAutoconnect => {
                if let Some((uuid, enabled, name)) = self.selected_autoconnect_target() {
                    commands.push(Command::ToggleAutoconnect {
                        uuid,
                        enabled: !enabled,
                    });
                    let state = if enabled { "off" } else { "on" };
                    self.toast(
                        format!("Autoconnect {state} for {name}…"),
                        ToastLevel::Info,
                        now,
                    );
                } else {
                    self.toast(
                        "Autoconnect is only available for saved profiles",
                        ToastLevel::Warning,
                        now,
                    );
                }
            }
            Action::ToggleWifi => {
                let enabled = !self.data.radios.wifi_enabled;
                commands.push(Command::ToggleWifi { enabled });
                let state = if enabled { "on" } else { "off" };
                self.toast(format!("Turning Wi-Fi {state}…"), ToastLevel::Info, now);
            }
            Action::Rescan => {
                if !self.data.radios.wifi_enabled {
                    self.toast("Wi-Fi is disabled", ToastLevel::Warning, now);
                } else if self.scan.begin(now) {
                    commands.push(Command::Scan);
                } else {
                    self.toast(
                        "Scan is cooling down — wait a moment",
                        ToastLevel::Warning,
                        now,
                    );
                }
            }
            Action::Filter => return browse.open_filter(),
            Action::Details => {
                if self.details_panel_visible() {
                    self.toast("Details are already shown", ToastLevel::Info, now);
                } else if let Some((title, rows)) = self.details_for_selection() {
                    return Mode::Details(Details::new(title, rows, browse));
                } else {
                    self.toast("Nothing selected", ToastLevel::Warning, now);
                }
            }
            Action::AddConnection => {
                return Mode::Editor(ConnectionEditor::add_hidden_wifi(browse));
            }
            Action::NewProfile => return Mode::Chooser(Chooser::new(browse)),
            Action::EditConnection => {
                if let Some((uuid, _, name)) = self.selected_autoconnect_target() {
                    let editable = self.data.find_saved_uuid(uuid).is_some_and(|profile| {
                        profile.kind.is_wifi()
                            || profile.kind.is_ethernet()
                            || profile.kind.is_wireguard()
                            || profile.kind.is_openvpn()
                    });
                    if editable {
                        self.pending_profile = Some(uuid);
                        commands.push(Command::LoadProfile { uuid });
                        self.pending_profile_toast = Some(self.toast_with_id(
                            format!("Loading {name}…"),
                            ToastLevel::Info,
                            now,
                        ));
                        return Mode::Browse(browse);
                    }
                    return Mode::Editor(ConnectionEditor::edit_saved(uuid, name, browse));
                }
                self.toast(
                    "Editing is only available for saved profiles",
                    ToastLevel::Warning,
                    now,
                );
            }
            Action::Help => return Mode::Help(Help::new(browse)),
            Action::Escape => return Mode::Browse(browse.clear_filter()),
            _ => {}
        }
        Mode::Browse(browse)
    }

    fn dispatch_filter(&mut self, filter: Filter, action: Action, _now: Instant) -> Mode {
        let mut filter = filter;
        match action {
            Action::Enter => {
                let mode = filter.accept();
                self.clamp_selection();
                mode
            }
            Action::Escape => filter.cancel(),
            Action::Char(character) => {
                filter
                    .input_mut()
                    .handle(InputRequest::InsertChar(character));
                self.clamp_selection();
                Mode::Filter(filter)
            }
            Action::Backspace => {
                filter.input_mut().handle(InputRequest::DeletePrevChar);
                self.clamp_selection();
                Mode::Filter(filter)
            }
            Action::Delete => {
                filter.input_mut().handle(InputRequest::DeleteNextChar);
                Mode::Filter(filter)
            }
            Action::Left => {
                filter.input_mut().handle(InputRequest::GoToPrevChar);
                Mode::Filter(filter)
            }
            Action::Right => {
                filter.input_mut().handle(InputRequest::GoToNextChar);
                Mode::Filter(filter)
            }
            Action::Home => {
                filter.input_mut().handle(InputRequest::GoToStart);
                Mode::Filter(filter)
            }
            Action::End => {
                filter.input_mut().handle(InputRequest::GoToEnd);
                Mode::Filter(filter)
            }
            _ => Mode::Filter(filter),
        }
    }

    fn dispatch_connect(
        &mut self,
        flow: ConnectFlow,
        action: Action,
        now: Instant,
        commands: &mut Vec<Command>,
    ) -> Mode {
        match flow {
            ConnectFlow::NeedPassword(mut flow) => match action {
                Action::Escape => {
                    self.toast("Connection cancelled", ToastLevel::Info, now);
                    flow.cancel()
                }
                Action::Enter => {
                    if flow.input().is_empty() {
                        self.toast("Password cannot be empty", ToastLevel::Warning, now);
                        return Mode::Connect(ConnectFlow::NeedPassword(flow));
                    }
                    let (next, command) = flow.submit();
                    commands.push(command);
                    Mode::Connect(ConnectFlow::InFlight(next))
                }
                Action::Char(character) => {
                    flow.input_mut().handle(InputRequest::InsertChar(character));
                    Mode::Connect(ConnectFlow::NeedPassword(flow))
                }
                Action::Backspace => {
                    flow.input_mut().handle(InputRequest::DeletePrevChar);
                    Mode::Connect(ConnectFlow::NeedPassword(flow))
                }
                Action::Delete => {
                    flow.input_mut().handle(InputRequest::DeleteNextChar);
                    Mode::Connect(ConnectFlow::NeedPassword(flow))
                }
                Action::Left => {
                    flow.input_mut().handle(InputRequest::GoToPrevChar);
                    Mode::Connect(ConnectFlow::NeedPassword(flow))
                }
                Action::Right => {
                    flow.input_mut().handle(InputRequest::GoToNextChar);
                    Mode::Connect(ConnectFlow::NeedPassword(flow))
                }
                Action::Home => {
                    flow.input_mut().handle(InputRequest::GoToStart);
                    Mode::Connect(ConnectFlow::NeedPassword(flow))
                }
                Action::End => {
                    flow.input_mut().handle(InputRequest::GoToEnd);
                    Mode::Connect(ConnectFlow::NeedPassword(flow))
                }
                _ => Mode::Connect(ConnectFlow::NeedPassword(flow)),
            },
            ConnectFlow::InFlight(flow) => match action {
                Action::Escape => {
                    let remembered = flow.remembered();
                    let (mode, command) = flow.cancel();
                    commands.push(command);
                    if let Some(request) = remembered {
                        commands.push(Command::DiscardSecret { request });
                    }
                    self.toast("Connection cancelled", ToastLevel::Info, now);
                    mode
                }
                _ => Mode::Connect(ConnectFlow::InFlight(flow)),
            },
            ConnectFlow::AgentPassword(mut flow) => match action {
                Action::Escape => {
                    let (next, command) = flow.cancel();
                    commands.push(command);
                    Mode::Connect(ConnectFlow::InFlight(next))
                }
                Action::ToggleRemember => {
                    flow.toggle_remember();
                    Mode::Connect(ConnectFlow::AgentPassword(flow))
                }
                Action::Enter => {
                    if flow.input().is_empty() {
                        self.toast("Password cannot be empty", ToastLevel::Warning, now);
                        return Mode::Connect(ConnectFlow::AgentPassword(flow));
                    }
                    let (next, command) = flow.submit();
                    commands.push(command);
                    Mode::Connect(ConnectFlow::InFlight(next))
                }
                Action::Char(character) => {
                    flow.input_mut().handle(InputRequest::InsertChar(character));
                    Mode::Connect(ConnectFlow::AgentPassword(flow))
                }
                Action::Backspace => {
                    flow.input_mut().handle(InputRequest::DeletePrevChar);
                    Mode::Connect(ConnectFlow::AgentPassword(flow))
                }
                Action::Delete => {
                    flow.input_mut().handle(InputRequest::DeleteNextChar);
                    Mode::Connect(ConnectFlow::AgentPassword(flow))
                }
                Action::Left => {
                    flow.input_mut().handle(InputRequest::GoToPrevChar);
                    Mode::Connect(ConnectFlow::AgentPassword(flow))
                }
                Action::Right => {
                    flow.input_mut().handle(InputRequest::GoToNextChar);
                    Mode::Connect(ConnectFlow::AgentPassword(flow))
                }
                Action::Home => {
                    flow.input_mut().handle(InputRequest::GoToStart);
                    Mode::Connect(ConnectFlow::AgentPassword(flow))
                }
                Action::End => {
                    flow.input_mut().handle(InputRequest::GoToEnd);
                    Mode::Connect(ConnectFlow::AgentPassword(flow))
                }
                _ => Mode::Connect(ConnectFlow::AgentPassword(flow)),
            },
            ConnectFlow::Failed(flow) => match action {
                Action::Escape => {
                    self.toast("Connection closed", ToastLevel::Info, now);
                    flow.cancel()
                }
                Action::Enter => {
                    let attempt = self.next_attempt();
                    match flow.retry(attempt) {
                        RetryOutcome::PromptPassword(prompt) => {
                            Mode::Connect(ConnectFlow::NeedPassword(prompt))
                        }
                        RetryOutcome::Activate(next, command) => {
                            commands.push(command);
                            Mode::Connect(ConnectFlow::InFlight(next))
                        }
                    }
                }
                _ => Mode::Connect(ConnectFlow::Failed(flow)),
            },
        }
    }

    fn dispatch_confirm(
        &mut self,
        confirm: ConfirmForget,
        action: Action,
        now: Instant,
        commands: &mut Vec<Command>,
    ) -> Mode {
        match action {
            Action::Enter => {
                let name = confirm.name().to_owned();
                let (mode, command) = confirm.confirm();
                commands.push(command);
                self.toast(format!("Forgetting {name}…"), ToastLevel::Info, now);
                mode
            }
            Action::Escape => confirm.cancel(),
            _ => Mode::ConfirmForget(confirm),
        }
    }

    fn dispatch_editor(
        &mut self,
        mut editor: ConnectionEditor,
        action: Action,
        now: Instant,
        commands: &mut Vec<Command>,
    ) -> Mode {
        match action {
            Action::Escape => {
                let message = if editor.is_add() {
                    "Hidden network entry cancelled"
                } else {
                    "Profile edit cancelled"
                };
                self.toast(message, ToastLevel::Info, now);
                editor.cancel()
            }
            Action::Enter => {
                if let Some(message) = editor.validation_error() {
                    self.toast(message, ToastLevel::Warning, now);
                    return Mode::Editor(editor);
                }
                self.sync_editor_existing(&mut editor);
                match editor.into_submission() {
                    EditorSubmission::AddHidden {
                        ssid,
                        security,
                        existing,
                        ..
                    } => {
                        let interface = self.default_wifi_interface();
                        let target = match existing {
                            Some(uuid) => Target::HiddenProfile {
                                ssid,
                                uuid,
                                interface,
                            },
                            None => Target::Wifi {
                                ssid,
                                security,
                                interface,
                                hidden: true,
                            },
                        };
                        self.start_target(target, now, commands)
                    }
                    EditorSubmission::Rename {
                        uuid,
                        name,
                        return_to,
                    } => {
                        commands.push(Command::Rename {
                            uuid,
                            name: name.clone(),
                        });
                        self.toast(
                            format!("Renaming profile to {name}…"),
                            ToastLevel::Info,
                            now,
                        );
                        Mode::Browse(return_to)
                    }
                }
            }
            Action::CycleSecurity(delta) => {
                editor.cycle_security(delta);
                Mode::Editor(editor)
            }
            Action::Char(character) => {
                editor
                    .input_mut()
                    .handle(InputRequest::InsertChar(character));
                self.sync_editor_existing(&mut editor);
                Mode::Editor(editor)
            }
            Action::Backspace => {
                editor.input_mut().handle(InputRequest::DeletePrevChar);
                self.sync_editor_existing(&mut editor);
                Mode::Editor(editor)
            }
            Action::Delete => {
                editor.input_mut().handle(InputRequest::DeleteNextChar);
                self.sync_editor_existing(&mut editor);
                Mode::Editor(editor)
            }
            Action::Left => {
                editor.input_mut().handle(InputRequest::GoToPrevChar);
                Mode::Editor(editor)
            }
            Action::Right => {
                editor.input_mut().handle(InputRequest::GoToNextChar);
                Mode::Editor(editor)
            }
            Action::Home => {
                editor.input_mut().handle(InputRequest::GoToStart);
                Mode::Editor(editor)
            }
            Action::End => {
                editor.input_mut().handle(InputRequest::GoToEnd);
                Mode::Editor(editor)
            }
            _ => Mode::Editor(editor),
        }
    }

    fn dispatch_chooser(&mut self, mut chooser: Chooser, action: Action) -> Mode {
        match action {
            Action::Move(delta) => chooser.move_selection(delta),
            Action::Enter => {
                let kind = chooser.selected();
                return chooser.select(kind);
            }
            Action::SelectNewProfile(kind) => return chooser.select(kind),
            Action::ImportFile => return chooser.import(),
            Action::Escape => return chooser.cancel(),
            _ => {}
        }
        Mode::Chooser(chooser)
    }

    fn dispatch_import_path(
        &mut self,
        mut path: ImportPath,
        action: Action,
        now: Instant,
        commands: &mut Vec<Command>,
    ) -> Mode {
        match action {
            Action::Enter => {
                let typed = path.query().to_owned();
                if typed.trim().is_empty() {
                    self.toast("Enter a file path", ToastLevel::Warning, now);
                    return Mode::ImportPath(path);
                }
                let file = expand_home(&typed);
                if has_extension(&file, "ovpn") {
                    commands.push(Command::ImportOpenVpn { path: file });
                } else {
                    self.pending_import = Some(path.return_to().clone());
                    commands.push(Command::LoadImport { path: file });
                }
                path.cancel()
            }
            Action::Escape => path.cancel(),
            Action::Char(character) => {
                path.input_mut().handle(InputRequest::InsertChar(character));
                Mode::ImportPath(path)
            }
            Action::Backspace => {
                path.input_mut().handle(InputRequest::DeletePrevChar);
                Mode::ImportPath(path)
            }
            Action::Delete => {
                path.input_mut().handle(InputRequest::DeleteNextChar);
                Mode::ImportPath(path)
            }
            Action::Left => {
                path.input_mut().handle(InputRequest::GoToPrevChar);
                Mode::ImportPath(path)
            }
            Action::Right => {
                path.input_mut().handle(InputRequest::GoToNextChar);
                Mode::ImportPath(path)
            }
            Action::Home => {
                path.input_mut().handle(InputRequest::GoToStart);
                Mode::ImportPath(path)
            }
            Action::End => {
                path.input_mut().handle(InputRequest::GoToEnd);
                Mode::ImportPath(path)
            }
            _ => Mode::ImportPath(path),
        }
    }

    /// Close an existing-profile editor without saving.
    ///
    /// An imported profile is temporary in NetworkManager, so deleting it now
    /// keeps a discarded import out of the saved profile list.
    fn close_profile_editor(
        &mut self,
        editor: ProfileEditor<Existing>,
        commands: &mut Vec<Command>,
        now: Instant,
    ) -> Mode {
        if editor.is_imported() {
            commands.push(Command::Forget {
                target: Target::Profile {
                    uuid: editor.uuid(),
                    interface: editor.interface_name().map(str::to_owned),
                },
            });
            self.toast("Import discarded", ToastLevel::Info, now);
        }
        editor.into_mode()
    }

    fn dispatch_profile_editor(
        &mut self,
        mut editor: ProfileEditor<Existing>,
        action: Action,
        now: Instant,
        commands: &mut Vec<Command>,
    ) -> Mode {
        if !matches!(action, Action::RemovePeer) {
            editor.disarm_remove();
        }
        if apply_form_action(&mut editor, &action) {
            return Mode::ProfileEditor(editor);
        }

        match action {
            Action::AddPeer => {
                editor.add_peer();
            }
            Action::RemovePeer => {
                let index = match editor.form().current() {
                    Some(field) => match field.key() {
                        FieldKey::Peer(index, _) => Some(index),
                        _ => None,
                    },
                    None => None,
                };
                if let Some(index) = index {
                    if editor.remove_armed() == Some(index) {
                        editor.remove_peer();
                        self.toast("Peer removed", ToastLevel::Info, now);
                    } else {
                        editor.arm_remove(index);
                        self.toast("press again to remove", ToastLevel::Warning, now);
                    }
                }
            }
            Action::Escape => {
                if editor.is_dirty() {
                    if editor.close_armed() {
                        if !editor.is_imported() {
                            self.toast("Profile edit discarded", ToastLevel::Info, now);
                        }
                        return self.close_profile_editor(editor, commands, now);
                    }
                    editor.arm_close();
                    self.toast(
                        "unsaved changes — press again to discard",
                        ToastLevel::Warning,
                        now,
                    );
                } else {
                    return self.close_profile_editor(editor, commands, now);
                }
            }
            Action::SaveProfile => match editor.prepare_save() {
                Err(_) => {}
                Ok(save) => {
                    // An imported profile is only temporary, so even an
                    // unchanged map must be written to persist it.
                    if &save.map == editor.original()
                        && save.wallet.is_none()
                        && !editor.is_imported()
                    {
                        self.toast("No changes", ToastLevel::Info, now);
                        return editor.into_mode();
                    }
                    commands.push(Command::UpdateProfile {
                        uuid: save.uuid,
                        map: save.map,
                        wallet: save.wallet,
                    });
                    self.toast(format!("Saving {}…", save.name), ToastLevel::Info, now);
                    return editor.into_mode();
                }
            },
            Action::DeleteProfile => {
                let target = Target::Profile {
                    uuid: editor.uuid(),
                    interface: editor.interface_name().map(str::to_owned),
                };
                let name = editor.connection_name();
                return Mode::ConfirmForget(ConfirmForget::from_editor(target, name, editor));
            }
            _ => {}
        }
        Mode::ProfileEditor(editor)
    }

    fn dispatch_new_profile_editor(
        &mut self,
        mut editor: ProfileEditor<New>,
        action: Action,
        now: Instant,
        commands: &mut Vec<Command>,
    ) -> Mode {
        if !matches!(action, Action::RemovePeer) {
            editor.disarm_remove();
        }
        if apply_form_action(&mut editor, &action) {
            return Mode::NewProfileEditor(editor);
        }

        match action {
            Action::AddPeer => {
                editor.add_peer();
            }
            Action::RemovePeer => {
                let index = match editor.form().current() {
                    Some(field) => match field.key() {
                        FieldKey::Peer(index, _) => Some(index),
                        _ => None,
                    },
                    None => None,
                };
                if let Some(index) = index {
                    if editor.remove_armed() == Some(index) {
                        editor.remove_peer();
                        self.toast("Peer removed", ToastLevel::Info, now);
                    } else {
                        editor.arm_remove(index);
                        self.toast("press again to remove", ToastLevel::Warning, now);
                    }
                }
            }
            Action::Escape => {
                if editor.is_dirty() {
                    if editor.close_armed() {
                        self.toast("New profile discarded", ToastLevel::Info, now);
                        return editor.into_mode();
                    }
                    editor.arm_close();
                    self.toast(
                        "unsaved changes — press again to discard",
                        ToastLevel::Warning,
                        now,
                    );
                } else {
                    return editor.into_mode();
                }
            }
            Action::SaveProfile => match editor.prepare_save() {
                Err(_) => {}
                Ok(save) => {
                    if let Some((_, id)) = self.duplicate_wifi_ssid(&save.map) {
                        self.toast(
                            format!("another saved profile, {id}, uses this SSID"),
                            ToastLevel::Warning,
                            now,
                        );
                    }
                    if let Some((id, interface)) = self.duplicate_wireguard_interface(&save.map) {
                        self.toast(
                            format!("another saved profile, {id}, uses interface {interface}"),
                            ToastLevel::Warning,
                            now,
                        );
                    }
                    let name = save.name.clone();
                    commands.push(Command::AddProfile {
                        map: save.map,
                        wallet: save.wallet,
                        connect: save.connect,
                    });
                    self.toast(format!("Creating {name}…"), ToastLevel::Info, now);
                    return editor.into_mode();
                }
            },
            _ => {}
        }
        Mode::NewProfileEditor(editor)
    }

    /// The saved Wi-Fi profile that already uses the same SSID bytes, if any.
    fn duplicate_wifi_ssid(&self, map: &RawSettings) -> Option<(Uuid, String)> {
        let ssid = profile::parse(map).settings.wireless?.ssid;
        self.data
            .saved
            .iter()
            .find_map(|profile| match &profile.kind {
                SavedKind::Wifi { ssid: saved, .. } if saved.as_bytes() == ssid.as_slice() => {
                    Some((profile.uuid, profile.id.clone()))
                }
                _ => None,
            })
    }

    /// A saved WireGuard profile that already uses the new profile's interface.
    fn duplicate_wireguard_interface(&self, map: &RawSettings) -> Option<(String, String)> {
        let settings = profile::parse(map).settings;
        settings.wireguard.as_ref()?;
        let interface = settings.connection.interface_name.as_deref()?;
        self.data
            .saved
            .iter()
            .find(|profile| profile.interface.as_deref() == Some(interface))
            .map(|profile| (profile.id.clone(), interface.to_owned()))
    }

    /// Match the typed SSID to a saved Wi-Fi profile so the backend updates
    /// that exact UUID instead of looking up a display name that may belong to
    /// another connection type.
    fn sync_editor_existing(&self, editor: &mut ConnectionEditor) {
        let existing = if editor.is_add() && !editor.name().is_empty() {
            let interface = self.default_wifi_interface();
            self.data
                .saved_wifi_profile(editor.name(), interface.as_deref())
                .map(|profile| profile.uuid)
        } else {
            None
        };
        editor.set_existing_profile(existing);
    }

    fn default_wifi_interface(&self) -> Option<String> {
        self.data
            .devices
            .iter()
            .find(|device| device.kind == DeviceKind::Wifi && device.state.is_connected())
            .or_else(|| {
                self.data
                    .devices
                    .iter()
                    .find(|device| device.kind == DeviceKind::Wifi)
            })
            .map(|device| device.interface.clone())
            .or_else(|| {
                self.data
                    .networks
                    .first()
                    .map(|network| network.interface.clone())
            })
    }

    /// Start activating `target`, prompting first when it needs a secret.
    fn start_target(&mut self, target: Target, now: Instant, commands: &mut Vec<Command>) -> Mode {
        let attempt = self.next_attempt();
        if target.needs_password() {
            return Mode::Connect(ConnectFlow::NeedPassword(Flow::prompt(target, attempt)));
        }

        let name = target.label();
        commands.push(Command::Activate {
            attempt,
            target: target.clone(),
            secret: None,
        });
        self.toast(format!("Connecting to {name}…"), ToastLevel::Info, now);
        Mode::Connect(ConnectFlow::InFlight(Flow::start(target, attempt)))
    }

    fn begin_connect(&mut self, browse: Browse, now: Instant, commands: &mut Vec<Command>) -> Mode {
        let Some(target) = self.selected_target() else {
            self.toast(
                "Nothing to connect — select a network or saved profile",
                ToastLevel::Warning,
                now,
            );
            return Mode::Browse(browse);
        };

        if self.selected_is_active() {
            self.toast("Already connected", ToastLevel::Info, now);
            return Mode::Browse(browse);
        }

        // An unsaved 802.1X network has no stored profile to update and the
        // nmrs quick-connect path has no secrets, so open the create editor
        // instead.
        if let Target::Wifi {
            ssid,
            security: crate::nm::SecurityKind::Enterprise,
            interface,
            ..
        } = &target
        {
            return Mode::NewProfileEditor(ProfileEditor::new_profile_enterprise(
                ssid,
                interface.clone(),
                browse,
            ));
        }

        if let Target::Wifi {
            security: crate::nm::SecurityKind::Enterprise192,
            ..
        } = &target
        {
            self.toast(
                "WPA3-Enterprise 192-bit (EAP-TLS) is not supported",
                ToastLevel::Warning,
                now,
            );
            return Mode::Browse(browse);
        }

        if let Target::Wifi { security, .. } = &target
            && !security.is_supported()
        {
            self.toast(
                format!("{} networks are not supported in v1", security.label()),
                ToastLevel::Warning,
                now,
            );
            return Mode::Browse(browse);
        }

        self.start_target(target, now, commands)
    }

    /// Filter text currently in effect (live while the filter overlay is open).
    #[must_use]
    pub fn active_filter(&self) -> Option<&str> {
        match &self.mode {
            Mode::Filter(filter) => {
                let query = filter.query().trim();
                (!query.is_empty()).then_some(query)
            }
            other => other.filter_query(),
        }
    }

    /// Rebuild the filtered indices if the data or filter changed since the
    /// last lookup.
    fn refresh_visible(&self) {
        let filter = self.active_filter();
        let revision = self.data_revision;
        let mut visible = self.visible.borrow_mut();
        if !visible.matches(revision, filter) {
            visible.rebuild(&self.data, filter, revision);
        }
    }

    #[must_use]
    pub fn visible_networks(&self) -> Vec<&WifiNetwork> {
        self.refresh_visible();
        let visible = self.visible.borrow();
        visible
            .networks
            .iter()
            .map(|&index| &self.data.networks[index])
            .collect()
    }

    #[must_use]
    pub fn visible_ethernet(&self) -> Vec<&Device> {
        self.refresh_visible();
        let visible = self.visible.borrow();
        visible
            .ethernet
            .iter()
            .map(|&index| &self.data.devices[index])
            .collect()
    }

    #[must_use]
    pub fn visible_vpns(&self) -> Vec<&VpnProfile> {
        self.refresh_visible();
        let visible = self.visible.borrow();
        visible
            .vpns
            .iter()
            .map(|&index| &self.data.vpns[index])
            .collect()
    }

    #[must_use]
    pub fn visible_saved(&self) -> Vec<&SavedProfile> {
        self.refresh_visible();
        let visible = self.visible.borrow();
        visible
            .saved
            .iter()
            .map(|&index| &self.data.saved[index])
            .collect()
    }

    #[must_use]
    pub fn visible_devices(&self) -> Vec<&Device> {
        // The filter applies to the current tab's list, not the device sidebar.
        self.data.devices.iter().collect()
    }

    fn visible_len(&self, tab: Tab) -> usize {
        self.refresh_visible();
        let visible = self.visible.borrow();
        match tab {
            Tab::Wifi => visible.networks.len(),
            Tab::Ethernet => visible.ethernet.len(),
            Tab::Vpn => visible.vpns.len(),
            Tab::Saved => visible.saved.len(),
        }
    }

    /// Number of rows in the current tab's list after filtering.
    #[must_use]
    pub fn current_list_len(&self) -> usize {
        self.visible_len(self.nav.tab())
    }

    /// Number of rows in the focused pane.
    #[must_use]
    pub fn current_pane_len(&self) -> usize {
        match self.nav.pane() {
            Pane::Devices => self.data.devices.len(),
            Pane::List => self.current_list_len(),
        }
    }

    fn clamp_selection(&mut self) {
        let len = self.current_pane_len();
        self.nav.clamp(len);
    }

    fn selected_device(&self) -> Option<&Device> {
        self.visible_devices().get(self.nav.current()).copied()
    }

    fn selected_network(&self) -> Option<&WifiNetwork> {
        self.refresh_visible();
        let visible = self.visible.borrow();
        visible
            .networks
            .get(self.nav.current())
            .map(|&index| &self.data.networks[index])
    }

    fn selected_ethernet(&self) -> Option<&Device> {
        self.refresh_visible();
        let visible = self.visible.borrow();
        visible
            .ethernet
            .get(self.nav.current())
            .map(|&index| &self.data.devices[index])
    }

    fn selected_vpn(&self) -> Option<&VpnProfile> {
        self.refresh_visible();
        let visible = self.visible.borrow();
        visible
            .vpns
            .get(self.nav.current())
            .map(|&index| &self.data.vpns[index])
    }

    fn selected_saved(&self) -> Option<&SavedProfile> {
        self.refresh_visible();
        let visible = self.visible.borrow();
        visible
            .saved
            .get(self.nav.current())
            .map(|&index| &self.data.saved[index])
    }

    fn selected_is_active(&self) -> bool {
        if self.nav.pane() == Pane::Devices {
            return self
                .selected_device()
                .is_some_and(|device| device.state.is_connected());
        }
        match self.nav.tab() {
            Tab::Wifi => self
                .selected_network()
                .is_some_and(|network| network.active),
            Tab::Ethernet => self
                .selected_ethernet()
                .is_some_and(|device| device.state.is_connected()),
            Tab::Vpn => self.selected_vpn().is_some_and(|vpn| vpn.active),
            Tab::Saved => self.selected_saved().is_some_and(|profile| profile.active),
        }
    }

    fn selected_target(&self) -> Option<Target> {
        if self.nav.pane() == Pane::Devices {
            return self.selected_device().and_then(device_target);
        }
        match self.nav.tab() {
            Tab::Wifi => {
                let network = self.selected_network()?;
                if let Some(profile) = self
                    .data
                    .saved_wifi_profile(&network.ssid, Some(&network.interface))
                {
                    return Some(profile.target());
                }
                Some(Target::Wifi {
                    ssid: network.ssid.clone(),
                    security: network.security,
                    interface: Some(network.interface.clone()),
                    hidden: false,
                })
            }
            Tab::Ethernet => {
                let device = self.selected_ethernet()?;
                self.data
                    .saved_ethernet_profile(&device.interface)
                    .map(SavedProfile::target)
            }
            Tab::Vpn => self.selected_vpn().map(VpnProfile::target),
            Tab::Saved => self.selected_saved().map(SavedProfile::target),
        }
    }

    fn selected_disconnect_target(&self) -> Option<Target> {
        if self.nav.pane() == Pane::Devices {
            let device = self.selected_device()?;
            if !device.state.is_connected() {
                return None;
            }
            return device.active_uuid.map(|uuid| Target::Profile {
                uuid,
                interface: Some(device.interface.clone()),
            });
        }
        match self.nav.tab() {
            Tab::Wifi => {
                let network = self.selected_network()?;
                if !network.active {
                    return None;
                }
                self.data
                    .saved_wifi_profile(&network.ssid, Some(&network.interface))
                    .map(SavedProfile::target)
                    .or_else(|| {
                        Some(Target::Wifi {
                            ssid: network.ssid.clone(),
                            security: network.security,
                            interface: Some(network.interface.clone()),
                            hidden: false,
                        })
                    })
            }
            Tab::Ethernet => {
                let device = self.selected_ethernet()?;
                if !device.state.is_connected() {
                    return None;
                }
                device
                    .active_uuid
                    .map(|uuid| Target::Profile {
                        uuid,
                        interface: Some(device.interface.clone()),
                    })
                    .or_else(|| {
                        self.data
                            .saved_ethernet_profile(&device.interface)
                            .map(SavedProfile::target)
                    })
            }
            Tab::Vpn => {
                let vpn = self.selected_vpn()?;
                vpn.active.then(|| vpn.target())
            }
            Tab::Saved => {
                let profile = self.selected_saved()?;
                profile.active.then(|| profile.target())
            }
        }
    }

    fn selected_forget_target(&self) -> Option<(Target, String)> {
        if self.nav.pane() == Pane::Devices {
            let device = self.selected_device()?;
            let profile = self.data.saved_ethernet_profile(&device.interface)?;
            return Some((profile.target(), profile.id.clone()));
        }
        match self.nav.tab() {
            Tab::Wifi => {
                let network = self.selected_network()?;
                let profile = self
                    .data
                    .saved_wifi_profile(&network.ssid, Some(&network.interface))?;
                Some((profile.target(), profile.id.clone()))
            }
            Tab::Ethernet => {
                let device = self.selected_ethernet()?;
                let profile = self.data.saved_ethernet_profile(&device.interface)?;
                Some((profile.target(), profile.id.clone()))
            }
            Tab::Vpn => {
                let vpn = self.selected_vpn()?;
                Some((vpn.target(), vpn.id.clone()))
            }
            Tab::Saved => {
                let profile = self.selected_saved()?;
                Some((profile.target(), profile.id.clone()))
            }
        }
    }

    fn selected_autoconnect_target(&self) -> Option<(uuid::Uuid, bool, String)> {
        if self.nav.pane() == Pane::Devices {
            return None;
        }
        match self.nav.tab() {
            Tab::Wifi => {
                let network = self.selected_network()?;
                let profile = self
                    .data
                    .saved_wifi_profile(&network.ssid, Some(&network.interface))?;
                Some((profile.uuid, profile.autoconnect, profile.id.clone()))
            }
            Tab::Ethernet => {
                let device = self.selected_ethernet()?;
                let profile = self.data.saved_ethernet_profile(&device.interface)?;
                Some((profile.uuid, profile.autoconnect, profile.id.clone()))
            }
            Tab::Vpn => {
                let vpn = self.selected_vpn()?;
                let profile = self.data.find_saved_uuid(vpn.uuid)?;
                Some((profile.uuid, profile.autoconnect, profile.id.clone()))
            }
            Tab::Saved => {
                let profile = self.selected_saved()?;
                Some((profile.uuid, profile.autoconnect, profile.id.clone()))
            }
        }
    }

    /// Title and label/value rows describing the current selection.
    #[must_use]
    pub fn details_for_selection(&self) -> Option<(String, Vec<(String, String)>)> {
        if self.nav.pane() == Pane::Devices {
            let device = self.selected_device()?;
            return Some((device.interface.clone(), device_details(device)));
        }
        match self.nav.tab() {
            Tab::Wifi => {
                let network = self.selected_network()?;
                Some((network.ssid.clone(), network_details(network)))
            }
            Tab::Ethernet => {
                let device = self.selected_ethernet()?;
                Some((device.interface.clone(), device_details(device)))
            }
            Tab::Vpn => {
                let vpn = self.selected_vpn()?;
                Some((vpn.id.clone(), vpn_details(vpn)))
            }
            Tab::Saved => {
                let profile = self.selected_saved()?;
                Some((profile.id.clone(), saved_details(profile)))
            }
        }
    }
}

/// Apply the form actions shared by the create and edit editors: field
/// navigation and text/secret buffer editing. Returns whether the action was
/// handled.
fn apply_form_action<S: EditorStyle>(editor: &mut ProfileEditor<S>, action: &Action) -> bool {
    if editor.is_editing() {
        match action {
            Action::Enter => editor.commit_edit(),
            Action::Escape => editor.cancel_edit(),
            Action::Char(character) => editor.handle_input(InputRequest::InsertChar(*character)),
            Action::Backspace => editor.handle_input(InputRequest::DeletePrevChar),
            Action::Delete => editor.handle_input(InputRequest::DeleteNextChar),
            Action::Left => editor.handle_input(InputRequest::GoToPrevChar),
            Action::Right => editor.handle_input(InputRequest::GoToNextChar),
            Action::Home => editor.handle_input(InputRequest::GoToStart),
            Action::End => editor.handle_input(InputRequest::GoToEnd),
            // Generate into the field being edited: commit what is typed, then
            // overwrite it with a fresh key.
            Action::GenerateKey => {
                editor.commit_edit();
                editor.generate_key();
            }
            _ => {}
        }
        return true;
    }
    match action {
        Action::NextField => editor.next_field(),
        Action::PrevField => editor.prev_field(),
        Action::Top => editor.top(),
        Action::Bottom => editor.bottom(),
        Action::EditField => editor.begin_edit(),
        Action::ToggleField => editor.toggle(),
        Action::CycleField(delta) => editor.cycle(*delta),
        Action::GenerateKey => editor.generate_key(),
        _ => return false,
    }
    true
}

/// Whether `path` has `extension`, ignoring ASCII case.
fn has_extension(path: &Path, extension: &str) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case(extension))
}

/// Expand a leading `~/` (or a lone `~`) to the user's home directory.
fn expand_home(path: &str) -> PathBuf {
    if let Some(base) = directories::BaseDirs::new() {
        if let Some(rest) = path.strip_prefix("~/") {
            return base.home_dir().join(rest);
        }
        if path == "~" {
            return base.home_dir().to_path_buf();
        }
    }
    PathBuf::from(path)
}

/// Whether a NetworkManager secret request belongs to an activation target.
///
/// Targets that carry a profile UUID match by UUID; a not-yet-saved Wi-Fi
/// target matches by SSID.
fn target_matches_request(target: &Target, connection: Uuid, ssid: &str) -> bool {
    match target {
        Target::Profile { uuid, .. }
        | Target::WifiProfile { uuid, .. }
        | Target::HiddenProfile { uuid, .. } => *uuid == connection,
        Target::Wifi { ssid: target, .. } => target == ssid,
        Target::Vpn { .. } => false,
    }
}

fn device_target(device: &Device) -> Option<Target> {
    match device.kind {
        DeviceKind::Wifi => device.active_uuid.map(|uuid| Target::Profile {
            uuid,
            interface: Some(device.interface.clone()),
        }),
        DeviceKind::Ethernet => device.active_uuid.map(|uuid| Target::Profile {
            uuid,
            interface: Some(device.interface.clone()),
        }),
        DeviceKind::Vpn => None,
        DeviceKind::Other => None,
    }
}

fn device_details(device: &Device) -> Vec<(String, String)> {
    vec![
        ("Interface".into(), device.interface.clone()),
        ("Type".into(), format!("{:?}", device.kind)),
        ("State".into(), device.state.label().into()),
        (
            "IPv4".into(),
            device.ip4.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "IPv6".into(),
            device.ip6.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "Speed".into(),
            device
                .speed_mbps
                .map_or_else(|| "—".into(), |speed| format!("{speed} Mbps")),
        ),
        (
            "Autoconnect".into(),
            device
                .autoconnect
                .map_or_else(|| "—".into(), |value| on_off(value).into()),
        ),
        (
            "Connection".into(),
            device
                .active_connection
                .clone()
                .unwrap_or_else(|| "—".into()),
        ),
        (
            "MAC".into(),
            device.mac.clone().unwrap_or_else(|| "—".into()),
        ),
    ]
}

fn network_details(network: &WifiNetwork) -> Vec<(String, String)> {
    vec![
        ("SSID".into(), network.ssid.clone()),
        ("Interface".into(), network.interface.clone()),
        ("Security".into(), network.security.label().into()),
        ("Band".into(), network.band().into()),
        (
            "Frequency".into(),
            network
                .frequency_mhz
                .map_or_else(|| "—".into(), |freq| format!("{freq} MHz")),
        ),
        ("Signal".into(), format!("{}%", network.signal)),
        (
            "BSSID".into(),
            network.bssid.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "State".into(),
            match (network.active, network.saved) {
                (true, _) => "connected",
                (false, true) => "saved",
                _ => "available",
            }
            .into(),
        ),
    ]
}

fn vpn_details(vpn: &VpnProfile) -> Vec<(String, String)> {
    vec![
        ("Name".into(), vpn.id.clone()),
        ("UUID".into(), vpn.uuid.to_string()),
        ("Provider".into(), vpn.provider.clone()),
        ("State".into(), on_off_active(vpn.active).into()),
        (
            "Interface".into(),
            vpn.interface.clone().unwrap_or_else(|| "—".into()),
        ),
    ]
}

fn saved_details(profile: &SavedProfile) -> Vec<(String, String)> {
    let kind = match &profile.kind {
        SavedKind::Wifi { ssid, .. } => format!("Wi-Fi ({ssid})"),
        other => other.label(),
    };
    vec![
        ("Name".into(), profile.id.clone()),
        ("UUID".into(), profile.uuid.to_string()),
        ("Type".into(), kind),
        ("Autoconnect".into(), on_off(profile.autoconnect).into()),
        ("State".into(), on_off_active(profile.active).into()),
        (
            "Interface".into(),
            profile.interface.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "Last used".into(),
            if profile.timestamp_unix == 0 {
                "never".into()
            } else {
                profile.timestamp_unix.to_string()
            },
        ),
    ]
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

fn on_off_active(value: bool) -> &'static str {
    if value { "connected" } else { "inactive" }
}
