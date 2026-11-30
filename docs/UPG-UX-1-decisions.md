# UPG-UX-1: the one-click upgrade says what blocks it, what it is doing and why it stopped

Status: on `story/upg-ux-1`.

## Why

The control plane on the demo deployment was upgraded from the console three
times (0.1.52 to 0.1.53, and 0.1.53 to 0.1.55). What a deployment administrator
met:

| # | What happened | What is wrong |
|---|---|---|
| 1 | The upgrade stopped with "Upgrade stopped before completion (preflight_failed). Review the local runner journal". | The cause was one gateway whose certificate had expired. The console knew the gateway and did not name it. Finding it needed a shell on the server. |
| 2 | That stop came after the password, the two-factor code and a full database backup. | Everything needed to know the upgrade would stop was already in the database. |
| 3 | After the stop the same "Upgrade control plane" button was back. | It reads as "try again", and trying again stops at the same place. |
| 4 | A release published an hour earlier was not offered. | The catalog is read when the API starts and then every six hours. Nothing in the console reads it on request. Restarting the API container was the only way. |
| 5 | "Read release notes" and "Upgrade control plane" sit on top of each other. | No spacing between the link and the button. |
| 6 | The finished upgrade stays on the dashboard as a large amber card with two backup file names. | It is never dismissed and it has the colour of a warning. |
| 7 | While it runs, the card shows one line ("Pulling verified images"). | The runner reports six stages. The console shows the current one only, so there is no sense of how far it is. |
| 8 | After the control plane was upgraded, a gateway kept its older agent and newer features did not work through it. | Nothing says which gateways run an older agent. |

## Decisions

### D1. The console checks the gateways before it asks for a password

New `GET /api/v1/admin/upgrade/readiness`, deployment administrator only. It
reads the same gateway facts the host's preflight reads and sorts them with the
same code (`internal/upgradecheck`), so the two cannot disagree about a gateway:

| Finding | Blocks | Said as |
|---|---|---|
| Certificate expired | yes | "gw-a cannot reconnect: its certificate expired 3 days ago. Revoke it and enroll it again, or the upgrade will stop." |
| Agent below the supported policy version | yes | "gw-b runs an agent that is too old for this release (policy v14, needs v15). Update its agent first." |
| Never reported a version | yes | "gw-c has never reported. Confirm it is running, or revoke it." |
| Not reported in the last hour | no | "gw-d last reported 5 hours ago." |
| Agent version differs from the control plane's | no | D8 |

A gateway that has not reported is not listed a second time when it is already
listed for an expired certificate or for never having reported.

Each finding names the gateway and its organization. The answer carries no
host output.

Console: while an upgrade is offered or has stopped, the findings that block
are listed above the button under "Fix these first", with a link to Gateways,
and the button is replaced by "Check again". The upgrade request itself is not
refused by the API on these findings: the host's preflight stays the authority
and is unchanged.

The host's preflight also checks that the database answers, that the migration
state is clean and that the backup just taken is verified. Those are not
repeated in the console: the first two would already show as a console that
does not work, and the third is produced by the upgrade itself.

### D2. A stopped upgrade says why, in words

Every reason the runner writes has a sentence. `preflight_failed` shows the
D1 findings as they are now. For the others:

| Reason | Sentence |
|---|---|
| `backup_failed`, `backup_verification_failed` | "The database backup could not be created or did not verify. Nothing was changed." |
| `health_check_failed` | "The new version was started and did not pass its health check." |
| `approved_release_changed` | "The release changed between your approval and the upgrade. Nothing was changed. Review the release and approve it again." |
| `edge_network_conflict`, `app_access_admission_failed` | "The App Access setup on this server does not match what the new release needs. Nothing was changed." |
| `app_access_authority_changed` | "The App Access signing authority changed during the upgrade. Do not run it again; follow the restore runbook." |
| `handoff_failed`, `upgrade_failed`, anything else | "The upgrade stopped (code)." |

Under each: the command that shows the detail on the server,
`journalctl -u tunnex-upgrade-runner -n 200`. "Nothing was changed" is said only
for the reasons that stop before images are replaced.

The Local Sharing sentences already there stay.

### D3. After a stop the next step is named

A kept backup is labelled "Backup taken before the stop (kept)". With blocking
findings the button reads "Check again" (D1). Without them it stays "Upgrade
control plane" or "Run the upgrade again", as today.

### D4. "Check for updates"

New `POST /api/v1/admin/upgrade/check`, deployment administrator only. It reads
the signed catalog now and answers whether a newer release is offered. At most
one read every 30 seconds for the installation; a call inside that time answers
from the last read and says when it was. The six-hour read stays.

Console: a deployment administrator with nothing to upgrade sees one line on the
dashboard, "Tunnex v0.1.55 is installed. Check for updates", and the answer next
to it ("You are up to date, checked just now", or the card of D1 when there is
a newer release, or "The release catalog could not be read").

An installation with update checks turned off, or with no catalog address,
answers 409 `update_check_disabled` and the line is not shown.

### D5. The link and the button no longer overlap

Release notes and the action sit in one row with space between them and wrap on
a narrow screen.

### D6. A finished upgrade is one line that can be dismissed

"Tunnex v0.1.55 is installed." with "Details" (the two backup file names) and
"Dismiss". Neutral colours, not the amber of a pending upgrade. Dismissing is
remembered in the browser for that upgrade request; the line also leaves by
itself once the runner state is replaced by a later one.

### D7. The six stages are shown

Verify the signed release, back up the database, run preflight, pull images,
restart, check health: a list with each stage marked done, in progress or
waiting. A stopped upgrade marks the stage it stopped in when the reason names
one (`backup_*` the backup, `preflight_failed` preflight, `health_check_failed`
the health check).

### D8. Gateways on another agent version are named

The readiness answer lists gateways whose reported agent version is a release
version and differs from the control plane's. The finished-upgrade line and the
upgrade card say "2 gateways run a different agent version than the control
plane (v0.1.55): gw-a (v0.1.47), gw-b (v0.1.50)." with a link to Gateways. It
says "different", not "older": versions are compared for equality only. It does
not block.

## Found and not changed here

- A gateway whose certificate expired has no "enroll again" action on its page,
  only Revoke; a new enrollment comes back as a new gateway.
- Agent certificates last 48 hours, so a control plane that is off for longer
  loses every gateway that was offline with it. Nothing in the console says so.
- `POST /api/v1/agent/rekey` exists and has no console action.
- The runner's `write_failure unknown ''` writes a state the API rejects (503
  `host_upgrade_state_invalid`).
- `Meta.upgrade.preflight_state` is always "required".
- Updating a gateway's agent from the console.

## Verification

Go: `internal/upgradecheck` (sorting, unit), `internal/http` with a real
database for the readiness and check endpoints (`upgux1_test.go`),
`cmd/preflight` builds and keeps its text. Web: `apps/web/test/upgux1.test.tsx`
and the existing `upgradecenter.test.tsx`.

No host script is changed, so the upgrade itself is as it was.

Local results on 2026-11-30: `internal/upgradecheck`, `cmd/preflight`, `db`,
`internal/hostupgrade`, `internal/release` and the full `internal/http` package
against a migrated database; web full suite (284 files); web production build.

### Walk on the test deployment

2026-11-30, this branch built on the test deployment, through its public
address as a throwaway deployment administrator.

| Decision | Check | Result |
|---|---|---|
| D1 | Readiness with the one real gateway | `blocked: false`, no findings, 1 gateway |
| D1 | A gateway row with a certificate expired two days ago added to the test database | `blocked: true`, one `certificate_expired` finding naming the gateway and its organization |
| D1 | The host preflight binary run in the same API container, same database | refuses on the same gateway ("1 of 2 gateway(s) CANNOT RECONNECT"), exit 1; the other three checks pass |
| D4 | Check for updates on an installation with no catalog | 409 `update_check_disabled` |
| D8 | Other agent version on a control plane built from source | not listed, as designed: the build has no release version to compare with |

Not walked: the card in the console with an upgrade offered, a stopped upgrade,
the stage list while an upgrade runs, the finished line, and a catalog read
that finds a newer release. The test deployment has no host upgrade runner and
no release catalog. Covered by tests; the next real upgrade of the demo
deployment is the first time these are seen live.

The walk account is deactivated and the added gateway row is removed.

