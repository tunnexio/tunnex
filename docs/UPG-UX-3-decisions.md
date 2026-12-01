# UPG-UX-3: the upgrade card describes the release that is offered, not the upgrade before it

Status: on `story/upg-ux-3`.

## Why

The demo deployment was upgraded to 0.1.56 from the console, and 0.1.57 was
published after it. "Check for updates" found the new release. The card that
then offered it read:

| # | What the card showed | What is wrong |
|---|---|---|
| 1 | Title "Tunnex v0.1.57 upgrade completed", above the "Upgrade control plane" button. | Nothing had been upgraded to 0.1.57. The server still holds the status of the last upgrade (to 0.1.56, finished). The card took its state from that status and its version from the new release. |
| 2 | "Database backup" and "Backup manifest" with two file names. | They are the backup taken before the upgrade to 0.1.56. On a card that offers 0.1.57 they read as a backup already taken for it. |
| 3 | The same would happen after a stopped upgrade: its reason, its stage list and its kept backup stay on the card when a later release is offered. | Read from the code; the stop reason belongs to another release. |
| 4 | While an upgrade runs the title still says "is available". | It is being installed. Nothing says that the console restarts and comes back by itself. |
| 5 | A stopped upgrade to the offered release is titled "is available". | "Stopped" was shown only when no release was offered, which is never the case for a release that failed to install. |
| 6 | Subtitle "open+enterprise Downtime: brief control-plane restart." | The first word is the catalog's token. |
| 7 | "Running tunnels continue from their applied state during the brief management-plane restart." and "The browser and API never receive Docker/root authority." | Internal terms. Neither says how long it takes or what the administrator will see. |
| 8 | An installation without upgrade support has a "Copy repair installer command" button. | The command is not shown and the button gives no sign that it copied. |

The upgrade to 0.1.57 was then run from that card and watched:

| # | What happened | What is wrong |
|---|---|---|
| 9 | While the control plane restarted, the stage list stayed on "Pull the new images · In progress" with "Restart the control plane · Waiting" under it, for about 20 seconds. | The API that reports the stage is the thing being restarted. The last stage read is shown until it answers again. |
| 10 | Under the card the whole overview disappeared and a red "Could not reach the API." took its place. It came back by itself. | During an upgrade the API being away is expected. It reads as a failure of the upgrade. |

Rows 1 to 3 are in every release that has the card: they appear on the second
upgrade of any installation.

## Decisions

### D1. The server's upgrade status is shown only when it is about this release

The status applies to the card when one of these is true:

- an upgrade is running;
- its target is the release that is offered (same source);
- no release is offered (the finished line of UPG-UX-1 D6, or a stopped upgrade);
- it is a refused request, which names no release (UPG-UX-2 D5): it is about
  the request just made.

Otherwise it is history. The card then offers the release as if no upgrade had
run: title "is available", no backup rows, no stage list, no stop reason, no
upgrade state.

Nothing is deleted on the server and no API answer changes. The earlier backup
stays on the server; it is named on the finished line while that line is
shown.

### D2. The title says which of four things is true

| Status that applies | Title |
|---|---|
| none, or idle | "Tunnex v0.1.57 is available" |
| running | "Upgrading to Tunnex v0.1.57" |
| stopped | "Tunnex v0.1.57 upgrade stopped" |
| finished | "Tunnex v0.1.57 upgrade completed" |

While it runs the card says: "Keep this page open. The console restarts for
about a minute during the upgrade and this page reconnects by itself. Devices
and gateways stay connected." The reconnecting line under it says "The control
plane is restarting" during an upgrade, and "cannot be reached right now"
otherwise.

### D3. The words

| Where | Before | Now |
|---|---|---|
| Subtitle | "open+enterprise" | "For the open and enterprise editions." A value the console does not know is shown as "Compatibility: (value)." |
| Before the password | "Create and verify a database backup, run preflight, then upgrade this control plane to v0.1.57. Running tunnels continue from their applied state during the brief management-plane restart." | "This backs up the database and checks the backup, runs preflight, then upgrades this control plane to v0.1.57. It usually takes a few minutes. Devices and gateways stay connected; this console is away for about a minute while it restarts." |
| Foot of the card | "The local runner verifies the signed release ... The browser and API never receive Docker/root authority." | "The upgrade runs on the server, not in this browser: it verifies the signed release, backs up the database, runs preflight, upgrades and checks health. This console is never given root access to the server." |
| No upgrade support | button only | the command is shown, the button answers "Copied", and the text says to run it once on the server |

"A few minutes" and "about a minute": the console upgrades of the demo
deployment to 0.1.56 and 0.1.57 each took under two minutes, and in the second
the console was away for about 30 seconds. A larger database takes longer to back up, so no number is promised.

### D4. The restart is shown as the restart

When an upgrade is running and the console cannot read its status, the stage
list and the state row show "Restart the control plane" as in progress, with
the stages before it done. Only a running upgrade at a stage before the restart
is moved; a stopped or finished one is shown as read.

This is an inference, and a safe one: the runner restarts the API only at that
stage, and a running upgrade whose API is away for another reason shows the
same line it showed before ("restarting ... Reconnecting") until it answers.

### D5. The overview under the card waits quietly

While an upgrade is running, an overview that cannot be read shows "The
overview returns when the control plane has restarted." in place of the red
error. When the upgrade ends the overview is read again at once. Outside an
upgrade the error is as before.

## Found and not changed here

- Dismissing the finished line also removes the note about gateways on another
  agent version. The Gateways page shows each agent's version.
- The stage list and the "Upgrade state" row say the current stage twice.
- A stopped upgrade to the offered release keeps the button "Upgrade control
  plane"; it does not say "try again".
- The card of the release that is installed is the one shown, so this change is
  seen on the first upgrade started from a release that has it.

## Verification

Web: `apps/web/test/upgux3.test.tsx` (a finished and a stopped earlier upgrade
leave nothing on the card of a newer release; a stopped upgrade to the offered
release keeps its reason and backup; the running title and note; every title;
the sentences; the command and "Copied"). The earlier upgrade tests still pass,
with one sentence updated.

Local results on 2026-12-01: web full suite (288 files), type check,
production build.

Rows 1, 2, 6 to 10 were seen on the demo deployment on 0.1.56 (the upgrade to
0.1.57 took about 70 seconds from the first stage to the finished line). The
fixes are verified by tests only: the card shown is the installed release's,
so they are first seen live on an upgrade started from a release that has
them. D5 has no test of its own; the overview page's existing tests pass.
