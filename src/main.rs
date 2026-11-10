//! CLI, terminal lifecycle, logging, and the main event loop.

use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use clap::Parser;
use crossterm::{
    event::{DisableMouseCapture, EnableMouseCapture, Event, EventStream, KeyEventKind},
    execute,
};
use futures::StreamExt;
use nmru::{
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
        print!("{}", nmru::config::default_config_toml());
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

    let control = loop {
        terminal.draw(|frame| ui.draw(frame, &app))?;

        let control = tokio::select! {
            event = input.next() => {
                match event {
                    Some(Ok(event)) => match event {
                        Event::Key(key) if key.kind == KeyEventKind::Press => {
                            if let Some(action) = keymap::map_key(&key, app.mode(), ui.keymap())
                                && dispatch(&mut app, &command_tx, action).await
                                    == ControlFlow::Quit
                            {
                                break ControlFlow::Quit;
                            }
                        }
                        Event::Mouse(mouse_event) => {
                            use crossterm::event::MouseEventKind;
                            let action = match mouse_event.kind {
                                MouseEventKind::ScrollDown => Some(Action::Move(1)),
                                MouseEventKind::ScrollUp => Some(Action::Move(-1)),
                                _ => None,
                            };
                            if let Some(action) = action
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
                    },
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
                    let commands = app.handle_backend_event(event, Instant::now());
                    send_commands(&command_tx, commands).await;
                }
                ControlFlow::Continue
            }
            _ = sigterm.recv() => break ControlFlow::Quit,
            _ = sighup.recv() => break ControlFlow::Quit,
            _ = sigint.recv() => break ControlFlow::Quit,
            _ = ticker.tick() => {
                let commands = app.tick(Instant::now());
                send_commands(&command_tx, commands).await;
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

fn init_logging(verbose: u8) -> Option<WorkerGuard> {
    let filter = match verbose {
        0 => EnvFilter::new("info"),
        1 => EnvFilter::new("debug"),
        _ => EnvFilter::new("trace"),
    };

    let Some(path) = nmru::config::log_path() else {
        let _ = tracing_subscriber::fmt()
            .with_writer(io::sink)
            .with_max_level(tracing::Level::WARN)
            .try_init();
        return None;
    };
    let parent = path.parent()?;
    if let Err(error) = std::fs::create_dir_all(parent) {
        let _ = tracing_subscriber::fmt()
            .with_writer(io::sink)
            .with_max_level(tracing::Level::WARN)
            .try_init();
        tracing::warn!(%error, "cannot create log directory");
        return None;
    }

    let (writer, guard) =
        tracing_appender::non_blocking(tracing_appender::rolling::never(parent, "nmru.log"));
    let _ = tracing_subscriber::fmt()
        .with_writer(writer)
        .with_ansi(false)
        .with_env_filter(filter)
        .try_init();
    Some(guard)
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
