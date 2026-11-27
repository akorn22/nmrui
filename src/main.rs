//! CLI, terminal lifecycle, logging, and the main event loop.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use clap::Parser;
use crossterm::{
    event::{
        DisableMouseCapture, EnableMouseCapture, Event, EventStream, KeyEventKind, MouseEventKind,
    },
    execute,
};
use futures::StreamExt;
use nmrui::{
    action::{Action, BackendEvent, Command, ControlFlow},
    app::App,
    cli::Cli,
    config::Config,
    keymap::{self, Keymap},
    nm::{
        agent,
        nmrs_backend::NmrsBackend,
        secrets::{NoneStore, SecretServiceStore, SecretStore},
        worker,
    },
    theme::{self, Theme},
    ui::Ui,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::mpsc,
    time::interval,
};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> color_eyre::Result<()> {
    color_eyre::install()?;
    let cli = Cli::parse();

    if cli.list_themes {
        for name in theme::theme_names() {
            println!("{name}");
        }
        return Ok(());
    }

    if cli.print_default_config {
        print!("{}", nmrui::config::default_config_toml());
        return Ok(());
    }

    let (config, mut warnings) = Config::load(cli.config.as_deref());
    let _log_guard = init_logging(cli.verbose);

    let ascii = cli.ascii || config.ascii_icons();
    let theme_name = config.theme_name(cli.theme.as_deref());
    let (palette, theme_warnings) = theme::resolve_palette(&theme_name, &config.theme.colors);
    warnings.extend(theme_warnings);
    let (keymap, keymap_warnings) = Keymap::from_config(&config.keys);
    warnings.extend(keymap_warnings);
    for warning in &warnings {
        tracing::warn!("{warning}");
    }
    let theme = Theme::detect_with(ascii, palette);

    let backend = Arc::new(
        NmrsBackend::new()
            .await
            .map_err(|error| color_eyre::eyre::eyre!("{error}"))?,
    );

    let (command_tx, command_rx) = mpsc::channel(64);
    let (event_tx, mut event_rx) = mpsc::channel(64);
    let (agent_tx, agent_rx) = mpsc::channel(8);
    // Open the wallet once. If it is unavailable, fall back to a store that
    // never finds or saves anything and show one warning toast.
    let store: Arc<dyn SecretStore> = match SecretServiceStore::connect().await {
        Ok(store) => Arc::new(store),
        Err(error) => {
            tracing::warn!(%error, "cannot open the wallet; passwords will not be remembered");
            let _ = event_tx
                .send(BackendEvent::WalletProblem {
                    message: "wallet unavailable; passwords will not be remembered".into(),
                    unavailable: true,
                })
                .await;
            Arc::new(NoneStore)
        }
    };
    // Register the secret agent for the lifetime of the process. If it fails,
    // the process still runs; only agent-owned Wi-Fi profiles cannot connect.
    let agent_error = agent::start(event_tx.clone(), agent_rx, Arc::clone(&store)).await;
    let worker_handle = tokio::spawn(worker::run(
        Arc::clone(&backend),
        command_rx,
        event_tx.clone(),
        agent_tx,
        store,
    ));

    if let Some(error) = agent_error {
        let _ = event_tx
            .send(BackendEvent::AgentError {
                message: format!("cannot register as secret agent: {error}"),
            })
            .await;
    }

    let mut app = App::new(&config);
    app.show_startup_warnings(&warnings, Instant::now());
    let ui = Ui::with_keymap(theme, keymap);

    let mouse = config.ui.mouse;
    let mut terminal = ratatui::init();
    let size = terminal.size()?;
    app.dispatch(
        Action::Resize {
            width: size.width,
            height: size.height,
        },
        Instant::now(),
    );
    let mut mouse_active = false;
    if mouse {
        match execute!(io::stdout(), EnableMouseCapture) {
            Ok(()) => mouse_active = true,
            Err(error) => tracing::warn!(%error, "cannot enable mouse capture"),
        }
    }
    let _terminal_guard = TerminalGuard {
        mouse: mouse_active,
    };
    // `ratatui::init` installs a hook that restores the screen but not mouse
    // capture. Chain it so a panic also stops mouse events from printing junk.
    install_mouse_panic_hook(mouse_active);
    let mut input = EventStream::new();
    let mut ticker = interval(Duration::from_millis(250));
    ticker.tick().await;

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sighup = signal(SignalKind::hangup())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    send_commands(&command_tx, app.startup_commands()).await;

    let mut dirty = true;
    let control = loop {
        if dirty {
            terminal.draw(|frame| ui.draw(frame, &app))?;
            dirty = false;
        }

        let control = tokio::select! {
            event = input.next() => {
                match event {
                    Some(Ok(event)) => {
                        let key_action = match &event {
                            Event::Key(key) if key.kind == KeyEventKind::Press => {
                                keymap::map_key(key, app.mode(), ui.keymap())
                            }
                            _ => None,
                        };
                        let mouse_action = match &event {
                            Event::Mouse(mouse_event) => mouse_action(mouse_event.kind),
                            _ => None,
                        };
                        if event_needs_redraw(&event, key_action.is_some()) {
                            dirty = true;
                        }

                        match event {
                            Event::Key(key) if key.kind == KeyEventKind::Press => {
                                if let Some(action) = key_action
                                    && dispatch(&mut app, &command_tx, action).await
                                        == ControlFlow::Quit
                                {
                                    break ControlFlow::Quit;
                                }
                            }
                            Event::Mouse(_) => {
                                if let Some(action) = mouse_action
                                    && dispatch(&mut app, &command_tx, action).await
                                        == ControlFlow::Quit
                                {
                                    break ControlFlow::Quit;
                                }
                            }
                            Event::Resize(width, height) => {
                                app.dispatch(Action::Resize { width, height }, Instant::now());
                            }
                            _ => {}
                        }
                    }
                    Some(Err(error)) => {
                        // In raw mode Ctrl-C is a key, not SIGINT, so without
                        // an input stream the TUI could not be quit at all.
                        tracing::warn!(%error, "terminal input stream failed; exiting");
                        break ControlFlow::Quit;
                    }
                    None => {
                        tracing::warn!("terminal input stream ended; exiting");
                        break ControlFlow::Quit;
                    }
                }
                ControlFlow::Continue
            }
            event = event_rx.recv() => {
                if let Some(event) = event {
                    dirty = true;
                    let commands = app.handle_backend_event(event, Instant::now());
                    send_commands(&command_tx, commands).await;
                }
                ControlFlow::Continue
            }
            _ = sigterm.recv() => break ControlFlow::Quit,
            _ = sighup.recv() => break ControlFlow::Quit,
            _ = sigint.recv() => break ControlFlow::Quit,
            _ = ticker.tick() => {
                let tick = app.tick(Instant::now());
                dirty |= tick.redraw;
                send_commands(&command_tx, tick.commands).await;
                ControlFlow::Continue
            }
        };

        if control == ControlFlow::Quit {
            break ControlFlow::Quit;
        }
    };

    tracing::info!(?control, "exiting");
    worker_handle.abort();
    drop(_terminal_guard);
    Ok(())
}

async fn dispatch(
    app: &mut App,
    command_tx: &mpsc::Sender<Command>,
    action: Action,
) -> ControlFlow {
    let dispatch = app.dispatch(action, Instant::now());
    send_commands(command_tx, dispatch.commands).await;
    dispatch.control
}

async fn send_commands(command_tx: &mpsc::Sender<Command>, commands: Vec<Command>) {
    for command in commands {
        if command_tx.send(command).await.is_err() {
            tracing::debug!("worker command channel closed");
            break;
        }
    }
}

/// The action a mouse event maps to, if any. Pointer moves are deliberately
/// ignored: mouse capture emits one for every cell crossed.
fn mouse_action(kind: MouseEventKind) -> Option<Action> {
    match kind {
        MouseEventKind::ScrollDown => Some(Action::Move(1)),
        MouseEventKind::ScrollUp => Some(Action::Move(-1)),
        _ => None,
    }
}

/// Whether an input event should cause a redraw.
fn event_needs_redraw(event: &Event, key_handled: bool) -> bool {
    match event {
        Event::Key(key) => key.kind == KeyEventKind::Press && key_handled,
        Event::Mouse(mouse_event) => mouse_action(mouse_event.kind).is_some(),
        Event::Resize(..) => true,
        _ => false,
    }
}

const LOG_FILE: &str = "nmrui.log";
const ROTATED_LOG_FILE: &str = "nmrui.log.1";
const MAX_LOG_BYTES: u64 = 1024 * 1024;

/// The default log filter for a `-v` count.
///
/// Verbosity only raises nmrui's own target; other crates (zbus in particular,
/// which can log D-Bus message bodies) stay at `warn`. `RUST_LOG` overrides
/// this when set.
fn log_filter(verbose: u8) -> String {
    let level = match verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    format!("warn,nmrui={level}")
}

fn sink_logging() {
    let _ = tracing_subscriber::fmt()
        .with_writer(io::sink)
        .with_max_level(tracing::Level::WARN)
        .try_init();
}

fn init_logging(verbose: u8) -> Option<WorkerGuard> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_filter(verbose)));

    let Some(path) = nmrui::config::log_path() else {
        sink_logging();
        return None;
    };
    let parent = path.parent()?;
    if let Err(error) = prepare_log_dir(parent) {
        sink_logging();
        tracing::warn!(%error, "cannot create log directory");
        return None;
    }
    if let Err(error) = rotate_log(parent) {
        sink_logging();
        tracing::warn!(%error, "cannot rotate log file");
        return None;
    }
    let file = match open_log_file(&path) {
        Ok(file) => file,
        Err(error) => {
            sink_logging();
            tracing::warn!(%error, "cannot open log file");
            return None;
        }
    };

    let (writer, guard) = tracing_appender::non_blocking(file);
    let _ = tracing_subscriber::fmt()
        .with_writer(writer)
        .with_ansi(false)
        .with_env_filter(filter)
        .try_init();
    Some(guard)
}

/// Create the log directory (if needed) as 0700 and fix its mode if it already
/// exists, for example from an older nmrui that left it at 0755.
fn prepare_log_dir(directory: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    set_mode(directory, 0o700)
}

/// Rotate `nmrui.log` to `nmrui.log.1` when it grew past 1 MiB.
///
/// The rename replaces an existing `nmrui.log.1`, so only one old log is kept.
fn rotate_log(directory: &Path) -> io::Result<()> {
    let path = directory.join(LOG_FILE);
    let size = match fs::metadata(&path) {
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if size > MAX_LOG_BYTES {
        fs::rename(&path, directory.join(ROTATED_LOG_FILE))?;
    }
    Ok(())
}

/// Open the log for appending, creating it as 0600 and fixing the mode of an
/// existing file that an older nmrui left at 0644.
fn open_log_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    set_mode(path, 0o600)?;
    Ok(file)
}

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    if permissions.mode() & 0o777 != mode {
        permissions.set_mode(mode);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

/// Chain onto the hook installed by `ratatui::init` and disable mouse capture.
fn install_mouse_panic_hook(mouse: bool) {
    if !mouse {
        return;
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(io::stdout(), DisableMouseCapture);
        previous(info);
    }));
}

struct TerminalGuard {
    mouse: bool,
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.mouse {
            let _ = execute!(io::stdout(), DisableMouseCapture);
        }
        ratatui::restore();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir() -> PathBuf {
        let unique = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let directory =
            std::env::temp_dir().join(format!("nmrui-log-{}-{unique}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        directory
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    #[test]
    fn verbose_levels_only_raise_the_nmrui_target() {
        assert_eq!(log_filter(0), "warn,nmrui=info");
        assert_eq!(log_filter(1), "warn,nmrui=debug");
        assert_eq!(log_filter(2), "warn,nmrui=trace");
        assert_eq!(log_filter(9), "warn,nmrui=trace");
    }

    #[test]
    fn log_directory_and_file_are_private() {
        let directory = temp_dir();
        fs::create_dir_all(&directory).expect("temp dir");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).expect("chmod dir");
        let path = directory.join(LOG_FILE);
        fs::write(&path, b"old").expect("write log");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod file");

        prepare_log_dir(&directory).expect("prepare dir");
        let _file = open_log_file(&path).expect("open log");

        assert_eq!(mode(&directory), 0o700);
        assert_eq!(mode(&path), 0o600);
        fs::remove_dir_all(directory).expect("clean temp dir");
    }

    #[test]
    fn a_log_larger_than_one_mib_is_rotated() {
        let directory = temp_dir();
        fs::create_dir_all(&directory).expect("temp dir");
        let path = directory.join(LOG_FILE);
        let rotated = directory.join(ROTATED_LOG_FILE);
        let contents = vec![b'x'; MAX_LOG_BYTES as usize + 1];
        fs::write(&path, &contents).expect("write big log");
        fs::write(&rotated, b"previous").expect("write old rotated log");

        rotate_log(&directory).expect("rotate");

        assert!(!path.exists(), "current log still exists");
        assert_eq!(fs::read(&rotated).expect("read rotated log"), contents);
        fs::remove_dir_all(directory).expect("clean temp dir");
    }

    #[test]
    fn a_log_of_exactly_one_mib_is_not_rotated() {
        let directory = temp_dir();
        fs::create_dir_all(&directory).expect("temp dir");
        let path = directory.join(LOG_FILE);
        fs::write(&path, vec![b'x'; MAX_LOG_BYTES as usize]).expect("write log");

        rotate_log(&directory).expect("rotate");

        assert!(path.exists(), "current log was rotated");
        assert!(!directory.join(ROTATED_LOG_FILE).exists());
        fs::remove_dir_all(directory).expect("clean temp dir");
    }

    #[test]
    fn a_missing_log_is_not_an_error() {
        let directory = temp_dir();
        fs::create_dir_all(&directory).expect("temp dir");

        rotate_log(&directory).expect("rotate");

        fs::remove_dir_all(directory).expect("clean temp dir");
    }

    fn mouse(kind: MouseEventKind) -> Event {
        Event::Mouse(crossterm::event::MouseEvent {
            kind,
            column: 1,
            row: 1,
            modifiers: crossterm::event::KeyModifiers::NONE,
        })
    }

    #[test]
    fn ignored_mouse_moves_and_other_events_do_not_request_a_redraw() {
        assert!(!event_needs_redraw(&mouse(MouseEventKind::Moved), false));
        assert!(!event_needs_redraw(&Event::FocusGained, false));
    }

    #[test]
    fn scroll_keys_and_resizes_request_a_redraw() {
        assert!(event_needs_redraw(
            &mouse(MouseEventKind::ScrollDown),
            false
        ));
        assert!(event_needs_redraw(&mouse(MouseEventKind::ScrollUp), false));
        let key = Event::Key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('j'),
            crossterm::event::KeyModifiers::NONE,
        ));
        assert!(event_needs_redraw(&key, true));
        assert!(!event_needs_redraw(&key, false));
        assert!(event_needs_redraw(&Event::Resize(80, 24), false));
    }
}
