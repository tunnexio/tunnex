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
| 8 | After the upgrade the browser still runs the console of the release before: the version at the foot of the menu is the old one, and a page of the old console that was not opened yet may no longer load. | The page is only replaced when the administrator reloads it. Seen in the walk below. |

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

### D7. The new release's console is loaded when the upgrade is healthy

A page that watched an upgrade run loads the console again once the upgrade is
healthy. The finished line ("Tunnex v0.1.60 is installed.") is then shown by
the new release's console, and the version at the foot of the menu is the new
one. A page opened after the upgrade finished, and an upgrade that stopped, do
not load it again.

## Found and not changed here

- The request to upgrade does not carry the release the administrator saw, so
  the API cannot refuse a changed release itself. The host does (D2).
- The six-hour read stays. A card that is only looked at can still be up to six
  hours old; it is corrected when the button is pressed.
- `Meta.upgrade.preflight_state` is always "required".
- Updating a gateway's agent from the console.

## Verification

Web: `apps/web/test/upgux4.test.tsx` and the existing upgrade tests.

Local results on 2026-12-02: web full suite, type check, production build.

### Walk in a browser before the tag

2026-12-02, this branch's console in a browser against a fixture that replays
the server's answers of an upgrade, including the seconds in which the API does
not answer. A card is otherwise first seen on the next real upgrade.

| Decision | Check | Result |
|---|---|---|
| D1 | v0.1.58 offered, catalog names v0.1.59, button pressed | card becomes v0.1.59 with the "was published after this page was loaded" line; no password asked; second press opens the confirmation for v0.1.59 |
| D5 | Upgrade run from request to healthy | "Request accepted", then each stage in turn in the list; no "Upgrade state" row from the first stage on |
| UPG-UX-3 D4, D5 | The API does not answer for 14 seconds | "Restart the control plane" in progress, "The control plane is restarting. Reconnecting…", the overview says it returns after the restart |
| D7 | The upgrade becomes healthy | the console is loaded again and shows "Tunnex v0.1.60 is installed." with Details and Dismiss |
| D4 | Dismiss | the installed line keeps the agent version note |
| D3 | An upgrade stopped at the backup | "Tunnex v0.1.60 upgrade stopped", the backup stage marked, the reason, "Try the upgrade again" |

Not walked: a real server. The first real upgrade from a release that has this
change is the upgrade after the one that installs it.
