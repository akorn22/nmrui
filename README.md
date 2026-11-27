# nmrui

A LazyVim-flavored NetworkManager TUI for Linux, written in Rust with
[ratatui](https://ratatui.rs) and [crossterm](https://github.com/crossterm-rs/crossterm).

`nmrui` talks to NetworkManager over the system D-Bus as your logged-in user.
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

- Wi-Fi scanning, connect (open / WPA2-PSK / WPA3-SAE / WPA2-Enterprise with
  PEAP or TTLS), hidden-network joins, disconnect, forget, and saved-profile
  activation
- A shared add/edit profile editor for hidden-network joins, saved-profile
  renaming (`connection.id`), autoconnect, Wi-Fi security (mode, password,
  password storage, 802.1X identity and CA), WireGuard (private key, interface,
  peers), and OpenVPN (`vpn.data` fields, TLS auth direction, password storage)
- Creating new Wi-Fi, Ethernet and WireGuard profiles from a minimal template,
  and deleting a saved profile from its editor
- Importing a wg-quick `.conf` file into a prefilled new WireGuard profile for
  review before it is saved, and an OpenVPN `.ovpn` file through `nmcli` into
  the profile editor
- Ethernet interface listing with link state, IP address, and saved-profile
  activation
- Saved WireGuard / OpenVPN profile activation and deactivation
- Wi-Fi radio toggle, autoconnect toggle, manual rescan with cooldown
- Live updates from NetworkManager signals
- Wi-Fi passwords are read from and saved to the Secret Service
  (`org.freedesktop.secrets`) wallet, with a per-prompt "remember" toggle
- Password, confirmation, details, and help overlays
- Five built-in palettes (TokyoNight Night/Storm/Day, Catppuccin Mocha,
  Gruvbox Dark), rounded floating modals with shadows, toasts, bufferline tabs,
  lualine-style statusline, and which-key hints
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
./target/release/nmrui --version
```

## Usage

```sh
nmrui [--config PATH] [--ascii] [--theme NAME] [--list-themes] [--print-default-config] [-v...] [--version]
```

| Flag | Meaning |
|---|---|
| `--config PATH` | Use an explicit config file |
| `--ascii` | Force ASCII icons and separators |
| `--theme NAME` | Built-in theme name (see below) |
| `--list-themes` | Print the built-in theme names and exit |
| `--print-default-config` | Print a complete, commented config file and exit |
| `-v`, `-vv` | Debug / trace logging |
| `--version` | Print the version |

### Themes

nmrui ships these built-in themes (`--list-themes` prints the list):

| Name | Description |
|---|---|
| `tokyonight` | TokyoNight Night (default); alias `tokyonight-night` |
| `tokyonight-storm` | TokyoNight Storm |
| `tokyonight-day` | TokyoNight Day (light) |
| `catppuccin-mocha` | Catppuccin Mocha |
| `gruvbox-dark` | Gruvbox Dark |

Names are case-insensitive. `--theme` overrides `ui.theme`.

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
| `R` | Edit the selected saved profile |
| `H` | Add a hidden Wi-Fi network |
| `n` | New Wi-Fi, Ethernet or WireGuard profile |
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
exists, nmrui reuses that exact profile, leaves its security unchanged, and only
marks it hidden, so the security choice is not shown. Edit works on the Saved
tab and on a saved profile selected in any list.

`n` opens a small chooser for a **new** profile: `w` picks Wi-Fi, `e` picks
Ethernet, `g` picks WireGuard, and `j` / `k` plus `Enter` choose the highlighted
one. The create form is the same editor as above, opened over a minimal
template. A new Wi-Fi profile starts as WPA2 with **System** password storage
and an empty SSID; leave the name empty and the SSID is used as the connection
name. The mode can be changed to 802.1X for a WPA2-Enterprise network. A new
WireGuard profile starts on `wg0`, does not autoconnect, and needs an interface
name, a private key (`Ctrl-g` generates one) and one IPv4 address; its name
falls back to the interface name. Saving sends the profile to NetworkManager
with `Settings.AddConnection`, and a wallet-owned Wi-Fi password is stored in
the Secret Service like any other. If a saved Wi-Fi profile already uses the
same SSID, nmrui still creates the profile but warns that another profile uses
it.

Pressing `Enter` on an unsaved 802.1X network opens the new-profile editor with
the SSID prefilled, the mode set to 802.1X and the cursor on Identity. A saved
802.1X profile activates through its stored profile as usual. Hidden-network
entry (`H`) still offers only the personal modes.

`i` in the chooser opens the import prompt: type the path of a wg-quick `.conf`
file (a leading `~/` is expanded) and press `Enter`. nmrui reads at most 1 MiB
and parses the file the way `nmcli connection import type wireguard` does:
the file stem becomes the profile and interface name, `[Interface]` keys fill
the addresses, DNS, listen port, fwmark, MTU and table, and every `[Peer]`
becomes a peer. The parsed values open in the normal new-WireGuard form with
the private key and peer preshared keys masked, so nothing is created until
you save. Unlike nmcli, the imported profile has autoconnect off; the form
shows this and lets you turn it back on. A family with no address is disabled,
and its DNS entries are dropped. Saving warns when another saved profile already
uses the interface name, but still allows it.

The same prompt accepts an OpenVPN `.ovpn` file. Those imports go through
`nmcli connection import type openvpn file <path>` (so the NetworkManager-openvpn
plugin and its `nmcli` tool must be installed), which creates the profile
without activating it. nmrui then loads the imported profile into the editor with
a success toast, so you can review the plugin's settings before saving anything.
Other file names still take the wg-quick path and are rejected unless they end in
`.conf`.

From the editor, `D` deletes the profile: it opens the same confirmation as `x`,
and confirming removes the profile (and its wallet entry) and closes the editor.
Cancelling returns to the editor with every edit intact. The create form has no
delete.

### Wallet

When NetworkManager asks for a Wi-Fi password, nmrui first looks in the Secret
Service (`org.freedesktop.secrets`) and answers without prompting on a hit —
including for autoconnect and for requests that are not nmrui's own attempt. It
reads the two formats desktop tools write:

| Written by | Attributes | Secret |
|---|---|---|
| nm-applet / GNOME | `connection-uuid`, `setting-name=802-11-wireless-security`, `setting-key=psk` | the plain passphrase |
| plasma-nm (QtKeychain) | `xdg:schema=org.qt.keychain`, `server=Network Management`, `user={uuid};802-11-wireless-security`, `type=plaintext` | a JSON object; nmrui takes its `psk` |

A legacy plasma-nm `type=map` item and malformed JSON are ignored. A locked or
unavailable wallet counts as a miss: a lookup never triggers an unlock prompt
(the desktop session unlocks the keyring), and nmrui shows one warning toast.

The NetworkManager password prompt has a `[x] remember in wallet` line, on by
default and toggled with `Tab`. When it stays on, the typed password is saved
in the nm-applet format once the connection succeeds. The line reads
`[ ] remember (wallet unavailable)` and cannot be toggled when the wallet was
locked or unreachable. Forgetting a saved profile deletes its stored passwords.
If the wallet cannot be opened at startup, nmrui runs without one and never
looks up or saves passwords.

All of this only applies to profiles whose password is agent-owned
(`802-11-wireless-security.psk-flags=1`). For system-owned passwords
(`psk-flags=0`, which is what new profiles get today) NetworkManager keeps the
password itself and never asks an agent.

### VPN passwords

When nmrui starts a VPN itself and NetworkManager asks for its secrets, nmrui
prompts for them and returns the answer to the VPN plugin. That is what makes an
imported OpenVPN profile with an agent-owned password (`password-flags=1`)
connectable. The prompt shows one secret at a time: NetworkManager's hint names
the key (OpenVPN normally asks for `password`), and an `x-vpn-message:` hint is
shown as a message above the input.

VPN secrets are never read from or written to the wallet, so the prompt has no
`remember in wallet` line; the answer is used for this activation only. Only
requests that belong to nmrui's own activation are answered. A VPN that
autoconnects or is started by another app still gets `NoSecrets`, so
NetworkManager can ask another agent. The same generic handling also covers
non-OpenVPN plugins whose NetworkManager agent protocol works this way; nmrui
has only been exercised against OpenVPN.

### Editing Wi-Fi security

The saved-profile editor's **Security** section is editable for personal Wi-Fi
profiles and for WPA2-Enterprise profiles with PEAP or TTLS (it stays read-only
when `key-mgmt` is WEP or another mode nmrui does not model). The personal mode
has three fields:

| Field | Values |
|---|---|
| Mode | Open, WPA2 (`wpa-psk`), WPA3 (`sae`), WPA & WPA2 Enterprise (`wpa-eap`) |
| Password | masked; never pre-filled because `GetSettings` has no secrets |
| Password storage | System (`psk-flags=0`), Wallet (`psk-flags=1`), Ask every time (`psk-flags=2`) |

Choosing **Open** removes the whole `802-11-wireless-security` section and the
`802-11-wireless.security` reference key. Moving from Open to WPA2/WPA3 adds
them back. A WPA2/WPA3 profile needs a password of 8–63 characters (or exactly
64 hexadecimal digits) when one has to be written: when the mode leaves Open, or
when the storage changes to System or Wallet. Switching to Ask every time or to
Open needs no password, and in edit mode an empty password field means
"unchanged" while neither the mode nor the storage changes.

A **System** password is written into the profile; a **Wallet** password is not
put in the profile map but saved through the secret agent into the Secret
Service. Leaving Wallet (for System or Ask every time) deletes the stored wallet
item. A wallet failure only shows a warning toast — the profile update itself
still succeeds.

An 802.1X profile adds an **802.1X** section with the EAP method, Phase 2, the
required Identity, optional Anonymous identity and Domain suffix, the password,
and the CA choice. The method choice reads **Protected EAP (PEAP)** or
**Tunneled TLS**, matching nmtui.

| EAP method | Phase 2 choices | Written key |
|---|---|---|
| Protected EAP (PEAP) | MSCHAPv2, GTC, MD5 | `phase2-auth` |
| Tunneled TLS | PAP, CHAP, MSCHAP, MSCHAPv2 (no EAP) | `phase2-auth` |
| Tunneled TLS | MSCHAPv2, MD5, GTC | `phase2-autheap` |

A profile with no inner method shows *(not set)* and keeps the section
unwritten until a method is picked; a new profile starts at PEAP/MSCHAPv2.
Choosing a method writes its one key and removes the other, because
NetworkManager rejects `phase2-auth` and `phase2-autheap` together. An unknown
inner value, `otp`, `tls`, both keys at once, or an `eap` value nmrui does not
model (for example TLS/FAST/LEAP, a list, or a missing value) keeps the whole
`802-1x` section read-only and is never rewritten.

| CA choice | Written settings |
|---|---|
| None | no `ca-cert`; `system-ca-certs` false — the server is not verified |
| System CA store | `system-ca-certs` true, no `ca-cert` |
| File | `ca-cert` = `file://<absolute path>` plus a NUL terminator |

A CA stored as a `data:` blob is shown read-only and its bytes are preserved.
`ca-path`, `system-ca-certs` together with `ca-cert`, and any `phase2-ca-*`
key are a combination nmrui does not model; they are shown read-only and kept
byte for byte.

Choosing **None** hides the Domain suffix row and shows a warning that says
what an imitating network can take: *no CA: an imitating network gets your
password in clear* for PAP, CHAP or GTC, and *no CA: an imitating network can
capture a crackable password hash* for the MSCHAP family. That is the common
university-network setup, not an accident of an empty field. With the System
CA store and no domain, the Domain row is shown with the warning *any public
CA's certificate is accepted: set the server domain*. This warning does not
block saving. `domain-match` and `altsubject-matches`, when present, are shown
read-only under Domain and preserved.

A new 802.1X profile must have an identity and a password when its storage is
System; an edited profile with an empty password field keeps the stored one.
The editor offers only System password storage in this version. A loaded
profile whose `password-flags` is 1 or 2 keeps those flags untouched, shows the
storage row read-only, and says *agent-owned: editing needs the next version*
(wallet support arrives with the secret-agent work). On an update NetworkManager
replaces all secrets of a setting, so nmrui reads the current `802.1X` secrets
with `GetSecrets` and carries a stored secret into the map only when its
`<key>-flags` is 0; agent-owned (1), not-saved (2) and not-required (4) secrets
are never written back. The merge covers all nine 802.1X secrets and redacts
them in debug output.

Keys nmrui does not edit, such as `phase1-auth-flags`, `openssl-ciphers`,
`phase1-peapver`, `phase1-peaplabel`, `auth-timeout` and `password-raw`, are
never written or removed by an edit. An edit that changes only the identity
leaves them byte-for-byte equal.

NetworkManager does not delete a previously stored system password when a
profile switches to Wallet or Ask every time (`psk-flags` 1 or 2). Switching
back to System brings that old password back. This is known NetworkManager
behaviour; nmrui does not try to purge it.

### Editing WireGuard profiles

`R` on a saved WireGuard profile opens the same editor, with a **WireGuard**
section and one **Peer N** section per peer. The WireGuard section has the
private key, a read-only public key, the listen port, MTU and fwmark; each peer
has its public key, endpoint, allowed IPs, keepalive and preshared key. The
editor validates the interface name (1–15 characters, no `/` or whitespace),
the listen port (1–65535), each endpoint (`host:port`, IPv6 hosts in brackets)
and refuses two peers with the same public key; every key must be a
base64-encoded 32-byte key.

Private and preshared keys are secrets: `GetSettings` never returns them, so the
fields start empty and an empty field means "unchanged". `Ctrl-g` on the Private
key field generates a fresh x25519 key and fills in the derived public key;
while a new private key is present the read-only Public key row shows it. A new
peer is appended with `a`; `X` removes the peer under the cursor after a "press
again to remove" confirmation. Saving rewrites `wireguard.peers` as a whole,
copying every key nmrui does not model from the peer with the same public key, so
nothing unknown is lost. NetworkManager matches peers by public key, so changing
a peer's public key makes it a new peer and its preshared key has to be entered
again.

New WireGuard secrets are written **System**-owned, and a profile that already
stores one differently keeps its flags; the wallet for WireGuard keys comes
later. Connected WireGuard profiles are activated and deactivated exactly like
the other saved profiles.

### Editing OpenVPN profiles

`R` on a saved OpenVPN profile opens the same editor with an **OpenVPN** section.
It edits the plugin's `vpn.data` map: gateway (`remote`), TCP, device, type,
username, password, password storage, CA, certificate, key, TLS auth key,
TLS auth direction, cipher, HMAC auth and remote-cert TLS. Username, password
and password storage are hidden for TLS profiles; certificate and key are hidden
for password-only profiles. Every `vpn.data` key nmrui does not model, such as
`challenge-response-flags` or the static-key fields, is preserved when the
profile is saved. Empty text fields remove their key.

`GetSettings` never returns `vpn.secrets`, so the password field starts empty
and means "unchanged". A new password with **System** storage is written to
`vpn.secrets.password` together with `password-flags=0`; **Wallet** and **Ask
every time** only change `password-flags`. Since NetworkManager replaces all VPN
secrets when an update carries any, nmrui reads `GetSecrets("vpn")` and merges
back the secrets it does not write. Other VPN plugins keep the simple rename
editor.

### Configurable keys

Key bindings live under `[keys.<context>]`. Each context has a fixed set of
commands; a command's list replaces its default chords, and an empty list
unbinds it:

```toml
[keys.browse]
connect = ["Enter", "l"]
next_tab = ["L"]
rescan = []          # unbind
```

A chord is a single case-sensitive character (`"j"`, `"G"`, `"?"`), a named key
(`Enter`, `Esc`, `Tab`, `Backspace`, `Delete`, `Up`, `Down`, `Left`, `Right`,
`Home`, `End`, `PageUp`, `PageDown`, `Space`, `F1`–`F12`), or a named key with
`ctrl+` or `alt+` (`"ctrl+d"`, `"alt+x"`). Named keys are case-insensitive.
Uppercase characters cover shifted letters, and `shift+tab` is the back-tab key;
no other `shift+<key>` combination is accepted. `Ctrl-C` always quits and cannot
be rebound. Text fields keep their fixed editing keys (characters, `Backspace`,
`Delete`, `←`/`→`, `Home`/`End`, `Enter` to submit, `Esc` to cancel).

The help overlay and the hint bar are generated from the active keymap, so they
always show the keys actually in effect.

| Context | Commands |
|---|---|
| `browse` | `move_down` `move_up` `top` `bottom` `half_page_down` `half_page_up` `switch_pane` `prev_tab` `next_tab` `tab_1`–`tab_4` `connect` `disconnect` `forget` `toggle_autoconnect` `toggle_wifi` `add_hidden` `edit` `new_profile` `rescan` `filter` `details` `help` `quit` `back` |
| `confirm` | `confirm` `cancel` |
| `failed` | `retry` `close` |
| `overlay` | `close` |
| `in_flight` | `cancel` |
| `chooser` | `move_down` `move_up` `wifi` `ethernet` `wireguard` `confirm` `cancel` |
| `editor` | `cycle_security_next` `cycle_security_prev` |
| `form` | `next_field` `prev_field` `edit_field` `toggle` `cycle_next` `cycle_prev` `generate_key` `add_peer` `remove_peer` `save` `delete` `close` `top` `bottom` |
| `agent_prompt` | `toggle_remember` |

If a user chord is also another command's default in the same context, the user
binding wins; the other command warns only if that leaves it unbound. If two
user entries bind the same chord, the earlier command in the context wins and a
warning is shown. Unknown contexts, unknown commands and unparsable chords each
warn and are skipped. Warnings appear as startup toasts and in the log.
`--print-default-config` prints a complete config with every default binding.

The UI is designed to remain usable at 80×24. Below 60×18 it shows a
"terminal too small" panel instead of a broken layout.

## Configuration

Configuration lives at `~/.config/nmrui/config.toml`. All keys are optional.

```toml
[ui]
icons = "nerd"        # nerd | ascii
theme = "tokyonight"  # any built-in theme name (see --list-themes)
mouse = true

[behavior]
scan_interval_secs = 15
confirm_forget = true

[theme.colors]        # optional per-color overrides for the selected theme
blue = "#89b4fa"      # #rrggbb (case-insensitive)
muted = 244           # or an xterm-256 index 0-255

[keys.browse]         # optional key-binding overrides (see "Configurable keys")
connect = ["Enter", "l"]
rescan = []
```

Run `nmrui --print-default-config` for the complete, commented default file.

`[theme.colors]` overrides individual palette slots on top of the selected
theme. The keys are `bg`, `surface`, `selection`, `fg`, `muted`, `blue`,
`cyan`, `purple`, `green`, `yellow`, `red`, `border` (inactive borders) and
`border_active` (which defaults to the theme's `blue`). Unknown keys and
malformed values are ignored. When the terminal has no true color, each RGB
value is mapped to the nearest xterm-256 color; an index override is used as
it is. `NO_COLOR` still forces monochrome.

Config and theme problems are written to the log and shown as startup warning
toasts.

Logs are written to `~/.local/state/nmrui/nmrui.log`. Passwords are never logged.

## Security notes

Secrets — WireGuard private keys and peer preshared keys, Wi-Fi PSKs, 802.1X
passwords and client-key passwords, and VPN secrets — are never written to the
log. Profile maps are redacted before any `Debug` output, and `-v`/`-vv` only
raise nmrui's own log target; other crates, including the D-Bus layer, stay at
`warn`.

The log at `~/.local/state/nmrui/nmrui.log` is created with mode `0600` inside a
`0700` directory, and existing files and directories are tightened too. At
startup an `nmrui.log` larger than 1 MiB is rotated to `nmrui.log.1`, replacing
the previous one.

PSKs held by the wallet are not limited to nmrui's own requests: the secret agent
answers every PSK request for a profile it knows, including requests from other
programs on the same session bus. Anyone who can talk to the user's D-Bus
session can therefore read wallet-held PSKs.

## Permissions

Normal local desktop sessions already allow the actions `nmrui` uses through the
distribution's polkit defaults. Remote or non-local sessions may need a narrow
polkit rule. See the project plan for an example rule limited to
`network-control`, `enable-disable-wifi`, `wifi.scan`, and
`settings.modify.system`.

Never run `nmrui` with `sudo`: that bypasses the local polkit context and can
create root-owned profiles under `/etc/NetworkManager`.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

Tests do not need NetworkManager. The reducer and render suites use fixed
fixtures, the worker suite drives a controllable `FakeBackend` for activation
failures and cancellation, and the secret-agent tests drive an in-memory
`FakeStore`, so no test touches the session bus or the real wallet.

## License

MIT. See [LICENSE](LICENSE).
