# CLI-UX-1: Linux command-line client, from install to removal

Status: decided (founder: "do recommended", 2026-12-14). Scope: one platform PR (`apps/cli`), one
tunnex-web PR (installer and guides). Purpose: a Linux user can install, sign in, connect to a private
application, check state and remove the device with no surprise, and tutorial video 31 can show it.

## What the review found (C1-C13) and what was checked on a real host

Read on origin/main `e32c50f5d`. Checked on a stock GCP Ubuntu 24.04.5 image:

- `resolvconf` is present (`/usr/sbin/resolvconf` from `systemd-resolved`, which is active). C6 does not
  hit stock Ubuntu; it hits Debian and minimal images without `systemd-resolved` or `openresolv`.
- `wg-quick` is absent. `wireguard-tools` is not installed by `get.tunnex.io/cli` on Linux (its Homebrew
  branch does install it). C5 is real.
- `sudo sh -c 'echo $HOME'` prints `/root`, with `SUDO_USER` set. `sudo tunnex up` therefore looks in
  `/root/.config/tunnex`. C4 is real.
- `secure_path` includes `/usr/local/bin` on Ubuntu, so C11 does not apply there.

## Decisions

**D1 — CLI devices are static profiles with a platform (C1, C3).**
`tunnex device create` sends `provisioning: "static"` and `platform` (`linux`, `macos`, `windows`, else
`other`), the same as the console's Add device. A static profile carries the site's approved subnets
and DNS forwarders, which a managed profile does not; the CLI has no route poller, so managed was wrong.
Side effect, accepted: the device can later show "Re-export needed" (D6, D7 give the remedy).

**D2 — The CLI never guesses a gateway or an organization (C2).**
Same rule as the console's `nodepick.ts`: eligible gateways are the active ones. One eligible gateway is
the default. Several is a question: the command stops, lists their names, and asks for `--gateway NAME`.
None is an error. `--gateway` accepts a name or ID and must name an active gateway. Organizations follow
the same rule with `--org NAME|ID`. No device is created and no one-time config is spent on a guess.

**D3 — `sudo` finds the user's files (C4).**
When running as root with `SUDO_USER` set, and neither `TUNNEX_STATE_DIR` nor `XDG_CONFIG_HOME` is set,
the state directory is `SUDO_USER`'s `~/.config/tunnex`. Files and directories the CLI creates there under
sudo are given back to that user (`SUDO_UID`/`SUDO_GID`), so the next plain run can read them. Files are
chowned through the open temporary file before the rename and directories with `lchown`, so root never
follows a symlink swapped into the user's directory.
The guide says `tunnex up` without sudo: `wg-quick` asks for sudo itself.

**D4 — The interface is called `tunnex` (C8).**
The config file becomes `tunnex.conf`, so `wg-quick` names the interface `tunnex`. An existing
`device.conf` is renamed on the next `up` when the old `device` interface is not running. While it is
running, `up` says to run `tunnex down` first, and `down` uses the old file.

**D5 — Pending approval is stated (C7).**
When creation returns `pending_approval`, the CLI says the device waits for an administrator (Devices,
Approvals) and that it will connect after approval. It does not say "Bring it up with: tunnex up" alone.

**D6 — `tunnex status` (C10).**
Prints: signed-in server and credential expiry; the device name, organization and gateway; the server's
device status (active, pending approval, revoked, or not found); "Re-export needed" with the remedy; and
whether the `tunnex` interface is up. Device facts come from `device.json` (written 0600 at create: id,
org id, name, gateway name; no key) and the device list the user may already read. A config created by an
older CLI has no `device.json`: status shows local facts and says so. Exit code 0 when connected and
active, 1 otherwise, so scripts can use it.

**D7 — Replace and revoke from the CLI (C10).**
`device create` refuses to overwrite an existing config (today it silently orphans the old device).
`device create --replace` creates the new device first, saves its config, then revokes the old one; if
the revoke fails, it says which device to revoke in the console. It refuses while the tunnel is up (the
running interface holds the old key and would look healthy while revoked). At the per-user device limit
the replacement cannot exist beside the old device, so the error says to revoke first. Revokes check the
status code alone (a 204 succeeds whatever headers it carries). `tunnex device revoke` brings the
tunnel down, revokes this machine's device (owners can revoke their own device without a verified
email) and deletes the local config and `device.json`. `logout` says the device stays active and how to
revoke it.

**D8 — DNS needs a resolver helper, checked before `up` (C6).**
If the config has a `DNS =` line and no `resolvconf` is on the path, `up` stops before touching the
interface and says to install `systemd-resolved` or `openresolv`. No more tunnel that appears and
deletes itself.

**D9 — WireGuard tools come with the install (C5).**
`get.tunnex.io/cli` installs `wireguard-tools` with `tunnex-cli` on every Linux package manager it
supports. When `wg-quick` is missing anyway, the CLI names the install command for the host's package
manager. Package metadata in `tunnexio/packages` (a Recommends) is a separate, later change.

**D10 — One install path in every guide (C9, C11).**
`curl -fsSL https://get.tunnex.io/cli | sh` is the install in `cli.md`, the /download Linux tab and the
quickstart. The raw binary stays as a fallback for hosts without a supported package manager. Upgrades
are the package manager's (`apt upgrade`, `dnf upgrade`). Pinned old tags are removed.

**D11 — Argument hygiene (C12).**
Usage errors exit 2 (`device create` without `--name`, unknown subcommands). `up --help`, `down --help`
and `status --help` print usage and do nothing. `login --server` must be `https://`, except a loopback
host for development; a plain `http://` server is refused before any token is exchanged.

**D12 — Headless sign-in picks the device code (C13).**
On Linux with neither `DISPLAY` nor `WAYLAND_DISPLAY`, `tunnex login` uses the device-code flow and says
so in one line. `--device` keeps working everywhere.

**D13 — Autostart is a documented recipe, not a command.**
The guide shows `wg-quick@tunnex` with the config copied to `/etc/wireguard/tunnex.conf` (0600). A
`--persist` flag is not added now.

**D14 — The video shows split tunnel only.**
Full tunnel stays documented; the tutorial does not show it.

## Not changed

- The device config remains one-time; nothing re-fetches a private key.
- No gateway agent or API change. The walk control plane needs no new build for D1-D12.
- Posture shows "Not supported" for Linux; that is the truth today and is not hidden.

## Tests (before code)

- `device create`: request carries static and platform; one/zero/several gateways and orgs; `--gateway`
  by name and ID, unknown or revoked refused; pending approval wording; existing config refused;
  `--replace` order (create, save, revoke) and revoke-failure wording; `device.json` contains no key.
- State dir under sudo: user home resolved, ownership given back; explicit env wins.
- `up`: migration of `device.conf`, refusal while the old interface runs, DNS without resolvconf refused
  before `wg-quick` runs, missing `wg-quick` names the package manager.
- `status`: each server status, no `device.json`, exit codes.
- `revoke`: down, revoke, local files removed; server refusal keeps local files.
- CLI arguments: exit 2 cases, `--help` on up/down/status, `http://` refused, loopback allowed.
- Headless login selection.

## Walk

Control plane `fqdn-test.tunnex.app` with its two gateways and private app (FQDN walk infra, reused). A
new Ubuntu 24.04 VM in a separate network is the client, so the app answers only through the tunnel. The
founder approves the device-code sign-in and any device approval, and revokes at the end if asked.
