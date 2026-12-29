# CLI-ROUTES-1: the Linux CLI picks up the administrator's new routes by itself

Status: decided (founder: "do F28 — the Linux CLI should get the admin's new routes automatically",
2026-12-29). Scope: one platform PR (`openapi`, `apps/api`, `apps/cli`). The tunnex-web change to
`docs/cli.md` follows after the release. Finding: smoke walk F28 (17 Dec), same root cause as CLI-UX-1 C1.

## Problem

A range approved after a CLI device was created never reaches the device:

- `tunnex up` while up fails with `wg-quick: 'tunnex' already exists`.
- `tunnex down; tunnex up` reuses the saved one-time config, whose AllowedIPs and DNS were baked at creation.
- Only `tunnex device create --replace` picks the range up, and that mints a new device and revokes the old one.

The same holds for a DNS forward added later, a device moved to another gateway (transfer or restore),
an active-hub change, and a re-addressed device.

## Current flow (origin/main f7abb014d)

- `apps/cli/internal/cli/device.go` `CreateDevice`: `POST /organizations/{org}/devices` with
  `provisioning: static` (CLI-UX-1 D1). The server generates the key pair and returns the whole config,
  private key included, once (`res.Config`). The CLI writes `tunnex.conf` 0600 and `device.json` (no key).
- `apps/api/internal/devices/service.go` `Create` (static branch, ~L755 and ~L1085): AllowedIPs =
  org pool + `exportEnrich` ranges (the org's approved routed ranges); `DNS =` the gateway's pool address
  when the org has a reachable DNS forward; endpoint and peer key from the active hub (`dialResolver`)
  or the device's node; MTU from `selectedGatewayMTU`. It records the issuance snapshot
  (`SetDeviceProvisioning`: mode, ranges, address, node).
- `apps/api/internal/devices/staleprofile.go` `ProfileStale` compares that snapshot with the current
  ranges, address and node. That is `needs_reexport` on `GET .../devices`.
- `apps/cli/internal/cli/wg.go` `WgQuick("up")`: picks `tunnex.conf`, checks `wg-quick` and the resolver,
  and runs `wg-quick up tunnex.conf`. Nothing asks the control plane anything.
- `apps/cli/internal/cli/status.go` `reportServerState`: on `needs_reexport` it says to run `--replace`.

How the desktop client stays current: it is a MANAGED device and polls
`GET /organizations/{org}/routed-ranges?device_id=` (ranges, forwards, active-hub dial) and applies them
through its helper, with per-domain resolvers. `PATCH .../devices/{id}/mode` with the same value is a
read-through of the managed mutable facts (pool-only AllowedIPs for split tunnel, no site DNS).

## Options considered

- **A. Reuse `routed-ranges?device_id=`, no API change.** Read-only and owner-checked, but the CLI would
  have to re-derive the static DNS rule (gateway address when forwards exist) and split its saved
  AllowedIPs into "pool" and "old ranges". Worse, the issuance snapshot never moves, so `needs_reexport`
  would say "Re-export needed" in the console and in `tunnex status` forever after the first new range,
  on a device that is in fact current. That contradicts the fix.
- **B. Make new CLI devices managed.** Reverses CLI-UX-1 D1, leaves every existing CLI device (static)
  stale, and managed facts have no single-resolver DNS answer for `wg-quick`.
- **C. A new owner-only endpoint that re-issues the static config's mutable facts (no key) and records
  the snapshot.** Chosen.

## Decisions

**D1 — New endpoint `POST /organizations/{orgId}/devices/{deviceId}/config-refresh` (`refreshDeviceConfig`).**
It answers the facts a fresh static Add device would bake NOW for this device: address(es), endpoint,
gateway public key, AllowedIPs, DNS, MTU, keepalive. It is computed by the same rules as the static
branch of `Create` (same `exportEnrich` ranges, same DNS rule, same `dialResolver`, same MTU choice,
same dual-stack rule). It never carries the private key: the server does not store it and cannot.
It is a POST because it writes the issuance snapshot (D2).

**D2 — The refresh records what it issued.** In the same transaction it updates the snapshot
(`SetDeviceProvisioning`: mode stays static, ranges, address, node) so `needs_reexport` turns false
once the device has been given the current facts, in the console and in `tunnex status`. An audit event
`device.config_refreshed` is written only when the snapshot actually changed (no audit row per `up`).
Residual, accepted: the snapshot moves when the facts are fetched, not when `wg-quick` applies them. If
the apply fails the CLI restores the old file and says so; the next `tunnex up` fetches again and the
CLI compares against its own file, not against the flag.

**D3 — Who may call it.** The device's owner only, with a verified email (`authorizeMutation`
org:view, as `updateDeviceMode`). Anyone else, administrators included, gets `404 device_not_found`
(no oracle, the same as `DeviceDial`). It is self-service in the RBAC-1 route matrix.

**D4 — Which devices.** Human, WireGuard, static devices only. Managed (desktop), agent, sandbox and
OpenVPN devices answer `409 device_not_refreshable`: they have their own channels. States:
active → 200; pending → `409 device_pending`; revoked → `409 device_revoked`; suspended or other →
`409 device_not_active`; gateway gone or not ready → `409 node_not_ready`.

**D5 — `tunnex up` refreshes first, every time.** With a 10-second deadline it calls D1, takes the
private key from the saved `tunnex.conf`, renders a new config with the same layout the server uses,
and writes it atomically 0600 (sudo ownership rules of CLI-UX-1 D3 apply) only when it differs from
the saved one (compared by meaning: addresses, DNS, MTU, peer, endpoint, AllowedIPs as sets,
keepalive; so a file written by `device create` is not rewritten for formatting). Then the D8 resolver
check runs on the final config and `wg-quick up` as before.

**D6 — When the refresh cannot be used.**

| Situation | `tunnex up` does |
|---|---|
| network error, timeout, 5xx | warns "could not reach the control plane, using the saved config (routes may be out of date)" and connects with the saved file |
| not signed in, credential expired, 401/403 | warns with the sign-in remedy and connects with the saved file (the WireGuard key does not depend on the CLI credential) |
| no `device.json` (config from an older tunnex) | warns that routes cannot be refreshed for it and to run `device create --replace` once, then connects with the saved file |
| `device.json` names another server than the credential | warns and connects with the saved file; never sends the device id to another server |
| 409 `device_not_refreshable` (e.g. a pre-CLI-UX-1 managed device) | warns with the `--replace` remedy and connects with the saved file |
| the new config adds a `DNS =` line and the host has no `resolvconf` (the saved one has none) | warns with the CLI-UX-1 D8 install hint and connects with the saved file |
| 409 `device_pending` | stops: "waits for an administrator (Devices → Approvals)"; `wg-quick` is not run |
| 409 `device_revoked`, 404 | stops with the existing revoked / not-found wording; if the tunnel is up it is brought down (a revoked peer carries nothing, and a dead full tunnel would black-hole the host) |

A laptop offline still connects to what it had. The config and the key are never printed.

**D7 — `tunnex up` while up applies the new config.** If nothing changed: "The tunnel is already up and
its config is current." and exit 0 (no more "already exists"). If it changed: `wg-quick down` with the
OLD file (so its DNS is torn down by the file that set it), write the new file, `wg-quick up`. The output
says the tunnel restarts briefly. If that `up` fails, the old file is restored and brought back up, and
the error says so. If the refresh fell back (D6) while up: the warning plus "already up", exit 0.
`wg syncconf` alone is not used: it does not add or remove the routes `wg-quick` created, so a new range
would sit in AllowedIPs without a route. In-place sync with route and DNS diffs is follow-up.

**D8 — No dedicated `tunnex sync` command.** `tunnex up` is the one verb; running it again is the refresh.

**D9 — `tunnex status`.** `needs_reexport` on an active device now reads "Routes or gateway changed on
the server since this config was issued — run 'tunnex up' to apply them." (was: `--replace`). The flag is
accurate again because of D2. Revoked and not-found keep the `--replace` remedy.

**D10 — Kept as they were.** The gateway and organization are never guessed (CLI-UX-1 D2): the refresh
names the device's own gateway from the server, never a choice. `--replace` and `device revoke` are
unchanged. No key over the wire after creation.

**D11 — The CLI validates every server value before it writes the file.** `wg-quick` runs `tunnex.conf`
as root, so a newline in a value could become a `PostUp` hook. Addresses and AllowedIPs must parse as
prefixes, resolvers as addresses, the endpoint as host:port with no whitespace, `=` or `#`, the gateway key
as 32 bytes of base64, MTU 576-65535, keepalive 0-65535. An invalid answer is a D6 fallback ("answered an
invalid config"), never a partial write. Lines a user added by hand to `tunnex.conf` are not kept when a
change is applied (the file is the CLI's).

## Security reasoning

- The response is network topology the owner's device already holds (or is entitled to, by the same
  rules that built its first config). No private key, no enrollment token, no address re-issue: the address
  is the device's current allocation, which the gateway already enforces.
- Owner-only, verified email, org-scoped lookup, no-oracle 404: a member cannot learn another device's
  existence, gateway or address.
- The client config is not a security boundary: the gateway enforces policy and peers whatever the file
  says. Falling back to a saved config cannot widen access.
- The CLI sends the refresh only to the server recorded with the device, over the credential's https
  (CLI-UX-1 D11), with a deadline.

## API changes

- `openapi/openapi.yaml`: path `/api/v1/organizations/{orgId}/devices/{deviceId}/config-refresh`
  (POST, tag devices), schema `DeviceConfigRefresh` {device, config{address, addresses, endpoint,
  peer_public_key, allowed_ips, dns, mtu, persistent_keepalive}}. Generated Go (api, cli) and TS.
- `devices.Service.RefreshStaticConfig`; handler `RefreshDeviceConfig`.
- RBAC-1 route matrix: `RefreshDeviceConfig` is self-service. Verified-email test gains the route.
- `docs/ux-console/06-mutation-operation-ledger.md`: a row, API/CLI-only (no console caller).

## What proves it (tests before code)

API (`internal/devices`, DB-backed, skip without `TUNNEX_TEST_DATABASE_URL`):
- refresh of a static device returns pool + current ranges and the gateway DNS when forwards exist, no
  key; after a range is added the device is stale, after the refresh it is not, and the audit is written
  once; a second refresh writes no audit.
- pending, revoked, managed, OpenVPN, other owner → the D4 codes.
API (`internal/http`, no DB): unverified email → 403; route matrix entry.
CLI (fake control plane):
- `up` when down: new range lands in `tunnex.conf`, key kept, key never printed, `wg-quick up`.
- `up` when down and unchanged: file not rewritten.
- `up` while up and unchanged: no `wg-quick`, exit 0, "current".
- `up` while up and changed: `down` (old file) then `up` (new file).
- `up` while up, new `up` fails: old file restored and brought up.
- control plane down / 5xx / expired credential / legacy config / server mismatch / not refreshable:
  warning, saved config used.
- pending: stops before `wg-quick`. Revoked: stops; tunnel brought down when up.
- `status` stale wording names `tunnex up`.

## Follow-up (not in this PR)

- CLI-ROUTES-2: keep current while up without a command (`tunnex up --watch`, or a systemd timer
  running `tunnex up`), and in-place apply (`wg syncconf` plus route and resolver diffs) so a change
  does not restart the tunnel.
- The D13 autostart recipe (`wg-quick@tunnex` from `/etc/wireguard/tunnex.conf`) uses a COPY that never
  refreshes. Until CLI-ROUTES-2 the guide must say to re-copy after `tunnex up` reports a change, or
  prefer `tunnex up` at login.
- Device-specific extras the desktop poll carries (IPsec cloud ranges, FQDN-policy forwards, AI ingress)
  are not in static exports today and are not added here; static parity first.
- The console's "Re-export needed" for static file/QR exports is unchanged (those have no CLI to refresh).

## Walk plan (not yet done; needs a control plane, a gateway and a Linux client)

1. Control plane built from this branch, one gateway with a LAN behind it, an Ubuntu 24.04 client VM in
   a separate network. Sign in with the device code, `tunnex device create --name walk`, `tunnex up`,
   `tunnex status` exit 0.
2. In the console, route a new LAN range through the gateway (Networks → Route a LAN) and approve it.
   Console shows "Re-export needed" for the device.
3. On the client, with the tunnel up: `tunnex up` → says it applies new routes and restarts briefly;
   `ip route` shows the new range on `tunnex`; a host in that range answers. Console: no longer stale.
   `tunnex status` exit 0, no re-export line.
4. `tunnex up` again → "already up and current", no restart.
5. Add a DNS forward for a domain resolvable in the new range; `tunnex up` → `DNS =` appears and the
   name resolves.
6. Block the control plane from the client (firewall), `tunnex down; tunnex up` → warning, connects with
   the saved config.
7. Device approval on, a second device pending: `tunnex up` stops with the approval message.
8. Revoke the device in the console while up: `tunnex up` → revoked message, tunnel down.
9. `tunnex device revoke`, clean up.
