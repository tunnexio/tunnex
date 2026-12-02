# UPG-UX-4: the upgrade card offers the release that is really there, and the rest of what UPG-UX-3 left

Status: on `story/upg-ux-4`.

## Why

On 2026-12-02 the demo deployment (v0.1.57) offered v0.1.58. v0.1.59 had been
published an hour earlier. The administrator approved the upgrade with the
password and the two-factor code, and the server refused it:

`error: upgrade blocked; the signed release no longer matches the release approved in the UI`

Nothing was changed, which is right. What is wrong is everything before it.

| # | What happened | What is wrong |
|---|---|---|
| 1 | The card offered a release the catalog no longer names. | The console reads the catalog when the API starts, every six hours, and on "Check for updates". The server's upgrade reads it again when it runs. Two releases a few hours apart make every approval in between fail. |
| 2 | The refusal came after the password and the two-factor code. | The catalog could have been read before they were asked for. |
| 3 | After the refusal the card still offered the old release, with the same button. | Trying again fails the same way until the six-hour read. v0.1.58 could not be installed on that deployment at all. |
| 4 | A stopped upgrade shows the button "Upgrade control plane". | It does not say that this is a second try (left open in UPG-UX-3). |
| 5 | Dismissing the finished line also removes the note that gateways run a different agent version. | The note is about the gateways, not about the upgrade that finished (left open in UPG-UX-3). It is also never shown on an installation that was not upgraded from the console. |
| 6 | The running card says the stage twice: in the "Upgrade state" row and in the stage list. | Left open in UPG-UX-3. |
| 7 | UPG-UX-3 D5 (the overview waits quietly during an upgrade) has no test of its own. | Left open in UPG-UX-3. |

## Decisions

### D1. The catalog is read when the administrator asks to upgrade

"Upgrade control plane" first reads the catalog (`POST
/api/v1/admin/upgrade/check`, the action behind "Check for updates"), then reads
what is offered.

- The same release is still offered: the confirmation opens, as before.
- Another release is offered: the confirmation does not open. The card becomes
  the card of that release and says "Tunnex v0.1.59 was published after this
  page was loaded. This card now shows it. Read its release notes, then
  upgrade." The administrator presses the button again.
- Nothing is offered any more: the card leaves and the installed line says so.
- The catalog cannot be read, or update checks are turned off: the confirmation
  opens, as before. The server's own check is unchanged and stays the authority.

The read is the existing one: at most one catalog read every 30 seconds for the
installation.

Nothing is approved that the administrator did not see: the confirmation names
the release, and it only opens for the release the card shows.

### D2. Not changed: the server's check

`deploy/upgrade.sh` still refuses a release other than the approved one. A
release published in the minute between the button and the password is still
refused there, with the existing sentence. After that refusal the button reads
the catalog again (D1), so the second try is for the right release. No host
script and no API contract is changed.

### D3. A stopped upgrade's button says it is a second try

When the upgrade to the offered release stopped, the button reads "Try the
upgrade again". With findings that block it stays "Check again" (UPG-UX-1 D1).
"Run the upgrade again" (the re-run of an installed release) is unchanged.

### D4. The agent version note belongs to the gateways

The note "1 gateway runs a different agent version than the control plane
(v0.1.59): gw-a (v0.1.53)." is shown to a deployment administrator whenever it
is true and no upgrade is running: on the installed line, on the finished line
and on the card. Dismissing the finished line does not remove it. It leaves
when the gateways run the control plane's version.

For this the console reads upgrade readiness whenever no upgrade is running,
not only when an upgrade is offered or has ended.

### D5. The stage is said once

The "Upgrade state" row is shown only for "Request accepted", which is not a
stage. From the first stage on, the stage list says where the upgrade is, and
the title says whether it runs, stopped or finished.

### D6. A test for the overview during an upgrade

`OverviewContent` with an upgrade running and an overview read that fails shows
"The overview returns when the control plane has restarted." and no error, and
reads the overview again when the upgrade ends.

## Found and not changed here

- The request to upgrade does not carry the release the administrator saw, so
  the API cannot refuse a changed release itself. The host does (D2).
- The six-hour read stays. A card that is only looked at can still be up to six
  hours old; it is corrected when the button is pressed.
- `Meta.upgrade.preflight_state` is always "required".
- Updating a gateway's agent from the console.

## Verification

Web: `apps/web/test/upgux4.test.tsx` and the existing upgrade tests.

Before the release is tagged the whole card is walked in a browser against a
recorded sequence of server answers (offered, changed release, running,
restart, finished, stopped), because a card is otherwise first seen on the next
real upgrade.
