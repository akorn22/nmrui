# nmru

A LazyVim-flavored NetworkManager TUI for Linux, written in Rust with
[ratatui](https://ratatui.rs) and [crossterm](https://github.com/crossterm-rs/crossterm).

`nmru` talks to NetworkManager over the system D-Bus as your logged-in user.
It never asks for `sudo` and does not create root-owned connection profiles.

```
╭──────────────────────────────────────────────────────────────────────────────╮
│  󰤨 Wi-Fi 5 │ 󰈀 Ethernet 1 │ 󰦝 VPN 1 │ 󰉉 Saved 4                            │
╰──────────────────────────────────────────────────────────────────────────────╯
╭ Devices ──────────────╮╭ 󰤨 Wi-Fi · not scanned ──────────────────────────────╮
│ 󰤨 wlan0   connected   ││ 󰤨 home-5G        WPA2   5G    ▂▄▆█  92%  󰄬         │
│ 󰈀 eth0    disconnected││ 󰤨 office         WPA3   2.4G  ▂▄▆_  70%  󰉉         │
│                       ││ 󰤨 Cafe_Free      open   2.4G  ▂▄__  34%             │
│ ── Radios ──          ││                                                     │
│   󰤨 Wi-Fi  on         ││                                                     │
│    WWAN  absent      ││                                                     │
╰───────────────────────╯╰─────────────────────────────────────────────────────╯
╭──────────────────────────────────────────────────────────────────────────────╮
│ NORMAL │ 󰤨 wlan0 · home-5G │ 192.168.1.42/24 │ ▂▄▆█ 92% │ Internet           │
╰──────────────────────────────────────────────────────────────────────────────╯
 ? help   ⏎ connect   d disconnect   x forget   a autoconnect   R edit   H add hidden
```

## Features

- Wi-Fi scanning, connect (open / WPA2-PSK / WPA3-SAE), hidden-network joins,
  disconnect, forget, and saved-profile activation
- A shared add/edit profile editor for hidden-network joins and saved-profile
  renaming (`connection.id`), plus autoconnect toggle
- Ethernet interface listing with link state, IP address, and saved-profile
  activation
- Saved WireGuard / OpenVPN profile activation and deactivation
- Wi-Fi radio toggle, autoconnect toggle, manual rescan with cooldown
- Live updates from NetworkManager signals
- Password, confirmation, details, and help overlays
- TokyoNight palette, rounded floating modals with shadows, toasts, bufferline
  tabs, lualine-style statusline, and which-key hints
- Nerd Font icons by default with a readable `--ascii` fallback
- 256-color fallback and `NO_COLOR` support
- Terminal restoration on quit, panic, `SIGTERM`, `SIGINT`, and `SIGHUP`

## Requirements

- Linux with NetworkManager and a system D-Bus
- Rust 1.90 or newer to build (edition 2024)

## Install

```sh
cargo install --path .
```

or build a release binary:

```sh
cargo build --release
./target/release/nmru --version
```

## Usage

```sh
nmru [--config PATH] [--ascii] [--theme NAME] [-v...] [--version]
```

| Flag | Meaning |
|---|---|
| `--config PATH` | Use an explicit config file |
| `--ascii` | Force ASCII icons and separators |
| `--theme NAME` | Theme name (currently only `tokyonight`) |
| `-v`, `-vv` | Debug / trace logging |
| `--version` | Print the version |

### Keybindings

| Key | Action |
|---|---|
| `j` / `k`, `↓` / `↑` | Move selection |
| `g` / `G` | Jump to top / bottom |
| `Ctrl-d` / `Ctrl-u` | Half-page down / up |
| `Tab` / `Shift-Tab` | Switch pane (devices / list) |
| `h` / `l`, `1`–`4` | Switch tab |
| `Enter` | Connect, activate, or confirm |
| `d` | Disconnect selected connection |
| `x` | Forget selected saved profile |
| `a` | Toggle autoconnect |
| `R` | Edit the selected saved profile name |
| `H` | Add a hidden Wi-Fi network |
| `w` | Toggle the Wi-Fi radio |
| `r` | Rescan Wi-Fi (cooldown-aware) |
| `/` | Filter the current list |
| `e` | Show details |
| `?` | Toggle help |
| `q` | Quit |
| `Esc` | Close modal, clear filter, or cancel activation |

`H` opens the add editor for a network that does not broadcast its SSID; `R`
opens the same editor in saved-profile mode with the current name prefilled.
In the add editor, `Tab` / `Shift-Tab` cycles between open, WPA2, WPA3, and
WPA2/WPA3 mixed security. If a saved Wi-Fi profile with the typed SSID already
exists, nmru reuses that exact profile, leaves its security unchanged, and only
marks it hidden, so the security choice is not shown. Edit works on the Saved
tab and on a saved profile selected in any list.

The UI is designed to remain usable at 80×24. Below 60×18 it shows a
"terminal too small" panel instead of a broken layout.

## Configuration

Configuration lives at `~/.config/nmru/config.toml`. All keys are optional.

```toml
[ui]
icons = "nerd"        # nerd | ascii
theme = "tokyonight"
mouse = true

[behavior]
scan_interval_secs = 15
confirm_forget = true
```

Logs are written to `~/.local/state/nmru/nmru.log`. Passwords are never logged.

## Permissions

Normal local desktop sessions already allow the actions `nmru` uses through the
distribution's polkit defaults. Remote or non-local sessions may need a narrow
polkit rule. See the project plan for an example rule limited to
`network-control`, `enable-disable-wifi`, `wifi.scan`, and
`settings.modify.system`.

Never run `nmru` with `sudo`: that bypasses the local polkit context and can
create root-owned profiles under `/etc/NetworkManager`.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

Tests do not need NetworkManager. The reducer and render suites use fixed
fixtures, and the worker suite drives a controllable `FakeBackend` for
activation failures and cancellation.

## License

MIT. See [LICENSE](LICENSE).
