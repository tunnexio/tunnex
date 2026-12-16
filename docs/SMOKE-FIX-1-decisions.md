# SMOKE-FIX-1 decisions: launch smoke-walk findings (v0.1.66)

Source: the launch smoke walk on a fresh public install of v0.1.66 (2026-12-16), findings F1-F17.
One story branch, `story/smoke-fix-1`, from `origin/main` ccf0166c6. Product principles held throughout:
no user confusion, security never weakened, plain English in the UI, features independent.

Out of scope here (listed only): **F3** (the packages publish ran before the release assets existed; the
fix is a `repository_dispatch` from the release workflow and needs a cross-repo token), **F14** (website
trial-mail copy, tunnex-web), and the demo notes (agent host deleted, personal account on gcp-app).

---

## F1 Gateways at exactly the limit say "exceeded"

**Root cause.** `apps/web/src/components/CeilingUpgrade.tsx:45` hard-codes "Gateway limit exceeded" and
`:55` says "Enrollment is blocked …" for every `used >= ceiling`, although `over` is already computed.

**Decision.** At `used === ceiling` the heading reads "Gateway limit reached · 2 of 2" and the line
"New gateways need more capacity or a retired gateway." "Exceeded" (with "N over the plan limit") stays
only for `used > ceiling` (for example after a downgrade). The expired/lapsed sentence
(`ceilingSentence`) is unchanged. The disclosure summary reads "Why no new gateway can be enrolled".

**Tests.** Web unit test: reached vs exceeded heading and sub-line.

## F2 First network silently gets "Original address" (real bug)

**Root cause.** `apps/web/src/pages/NetworkSetup.tsx:124-125`: the question "Traffic from other networks
arrives as" is offered only when the new range would link to another network (`linksToOthers`); otherwise
`chosenLanEgress` falls back to `preserve_source` and no PUT is made, so the first network keeps the column
default `preserve_source` (`apps/api/db/migrations/0235_site_lan_egress.up.sql:7`). The second network is
asked and defaults to Gateway address. Result: the first link works one way only.

**Decision.**
- Keep the DB default. 0235 deliberately keeps existing sites unchanged on upgrade, and
  `TestRouteLANByteIdentical` pins `RouteLAN` to the long path (RegisterSite has no gateway to check), so
  a server-side default in `RouteLAN` would break that invariant and could select a mode an old gateway
  cannot render.
- The wizard asks the question for **every new network** whose gateway can translate, default **Gateway
  address**, with a hint that it applies once another network exists.
- On Review, the wizard lists every other network still on **Original address** with a checked box "Also
  use Gateway address for <name>", so creating the first link is never one-way by surprise. After
  creation each checked network is switched (PUT lan-egress); a refusal (for example
  `gateway_upgrade_required`) is reported by name with "change it under Advanced". Unchecking keeps the
  network as it is and the Review says what that needs (routes in that network's cloud).
- Sites page "Route a LAN" (`Sites.tsx:700`) posts to the same `routed-lans` and creates links too, so it
  gets the same treatment: the new network uses Gateway address when its gateway can translate, and every
  network still on Original address is offered the switch (checked by default); refusals are named.

**Tests.** Web: first network PUTs `gateway_address`; second network with an `Original address` peer
PUTs both. Go: `nodes/ssi8_site_lan_masquerade_test.go` gets a case with two `gateway_address` sites whose
gateways each render the SNAT for traffic from the other (both directions by config).

## F4 Access Events: repeated denies not aggregated

**Root cause.** Aggregation exists (`apps/api/internal/accesslog/ingest.go:32,331`) but it is a
*per-source flood* collapse: more than 5 denies from one source **inside one 5-second agent report**
(`apps/node/internal/flowlog/drain.go:15`). The gateway logs every dropped packet, so one blocked
connection attempt is 1 SYN plus its retransmits (about 4 packets over ~15 s, spread across several
reports). 4 attempts gave ~16 rows, each batch under the threshold. Not broken; the threshold/window do not
fit "the same connection tried again".

**Decision.** Keep the stored log per packet and the per-source flood collapse unchanged (the sequence /
gap tamper evidence and SIEM export stay exact; rewriting stored rows across batches would break the
append-only log). The console groups repeated denies when it shows them: consecutive Denied rows on a page
with the same source, destination, port and protocol, each within 2 minutes of the next, render as **one
row with a count** ("Denied · 16 attempts") and the time range; opening it shows the newest event. CSV
export stays one line per recorded event. Docs must say exactly this (see the docs list).

**Tests.** Web unit test of the grouping function (same tuple grouped, different port not, gap > 2 min
not, allows never grouped).

## F5 Audit Log: "no recorded actor" banner and targets as IDs

**Root cause (a).** On a fresh install the actorless rows are `node.enrolled`
(`apps/api/internal/nodes/service.go:551`, one per gateway) and the hub-set change
(`service.go:1679`), both written with a nil actor. `node.rekeyed` (`nodes/rekey.go:249`) has the same bug
although its comment says `actor_system`; `ipsec/runtime_delivery.go:101,184` too.

**Decision (a).** Record named system actors: `gateway` for enrolment, re-key and IPsec runtime
reports; `site-routing` for the hub-set recompute. The console shows system actors in words ("Gateway",
"Site routing", other keys sentence-cased). The earlier ruling (show unattributed rows as a "gap in how we
record them") is **revised**: older rows stay unattributed (the table is append-only; no backfill) and are
shown as **System** with a calm, neutral note: "N events on this page were recorded by Tunnex itself
without naming which part. Newer events name it." No amber.

**Root cause (b).** `ResolveAuditTargetNames` (`apps/api/db/queries/audit_logs.sql:318`) has no
`policy_rule`, `site_subnet`, `ai_policy` or `vault_entry` branch.

**Decision (b).** Name, scoped to the organization: access rule as "source → destination" (group, agent
group, person, device, site or CIDR → resource, FQDN resource, group, site, Kubernetes service/cluster);
subnet as "10.20.0.0/24 · Network A"; `ai_policy` targets across provider connections, model grants
(group · model), agent groups, devices and the organization; Vault credentials **only when assigned**
(shared). Personal Vault titles stay unnamed, keeping the OBS-UX-1 privacy ruling
(`docs/OBS-UX-1-decisions.md:89`). A gone object keeps the shortened ID.

**Tests.** Go: nodes audit actor (DB-backed); resolver names for rule/subnet/ai_policy/vault (DB-backed).
Web: actor label + note wording; e2e `audit.spec.ts` updated if it asserts the old wording.

## F6 "Enable enforcing?" copy

**Root cause.** `apps/web/src/lib/policyview.ts:58,66`: broken sentence joins ("traffic. including",
"allow. you have").

**Decision.** "Enforcing blocks all traffic except what your rules allow. You have 1 allow rule.
Continue?"; zero rules: "You have no allow rules. Enforcing blocks all traffic, including your own
access, until you add rules. Continue?". Ruling D-a4 (the confirm never computes a blast radius from
rules) stands: "devices with no rule lose access" would re-implement the compiler. Full-tunnel devices
are listed **after** the change already (`policy_handlers.go:620`, a toast); listing them before needs a
new pre-commit endpoint and is not done here. Docs must say: the confirm shows your rule count; devices
using full tunnel lose internet access until a rule allows it, and the console names them right after
enforcement is turned on.

**Tests.** `policyview.test.ts` updated for the new sentences.

## F7 Access scope sentence starts lowercase

**Root cause.** `policyview.ts:1580-1589` builds "every device of …", "every host on site …", "any host
in …" in lowercase at the start of the sentence.

**Decision.** Capitalise those fixed phrases ("Every device of Finance …"). A person source label (name or
email) is never re-cased.

**Tests.** `k8sapirules.test.ts`, `k8sapiruleswiring.test.tsx`, `ruleoptions.test.ts` updated.

## F8 Desktop device default name from raw hostname

**Root cause.** The desktop client (tunnex-client repo) sends `tunnex-desktop-<hostname>`; the server
stores any name as given (`apps/api/internal/devices/service.go:672`). The CLI asks for `--name`.

**Decision.** Server-side, only for the managed desktop path (client public key, managed provisioning,
kind human, i.e. `managedHumanKeyReplayEligible`) **and** only for names in the desktop client's own
generated form (`tunnex-desktop-…`), a machine-generated name is replaced by a readable, deterministic
default: strip the `tunnex-desktop-` prefix, keep the first DNS label, and when
that label looks generated (`ip-1-2-3-4`, dotted/dashed IPv4, `localhost`, MAC-like, Windows
`DESKTOP-XXXXXXX`, empty) use "<OS> device" ("Mac device", "Windows device", "Linux device", "Device").
Names an administrator types (console Add device, CLI `--name`, agents, sandboxes) are never rewritten.
**Rename is not added here**: there is no rename endpoint, so it needs OpenAPI, generated code, RBAC,
audit and UI; that is its own story (DEV-RENAME-1). The desktop client should ask for a name at first
connect, prefilled with the computer's friendly name (macOS ComputerName, Windows device name), never
the DHCP hostname. Posture "Not evaluated" right after connect is expected until the first posture
report arrives (out of scope; noted for the client).

**Tests.** Go unit table for the normaliser; create path keeps admin-typed names.

## F9 Default SMTP sender `no-reply@tunnex.local`

**Root cause.** `apps/api/internal/config/config.go:268` defaults `SMTP_FROM` to `no-reply@tunnex.local`;
`deploy/tunnex.yml:108` passes it empty, so the fallback applies and Settings → Email delivery shows it.
`deploy/install.sh:1247,1250` proposes `no-reply@<address>` (an IP address when installed by IP).

**Decision.** Default sender is empty. When the sender is empty, mail is sent from the SMTP username if it
is an email address (env-configured and console-configured alike). Console Save/Test reject a sender (or
username fallback) on a reserved or local domain (`.local`, `.localhost`, `.internal`, `.invalid`,
`.test`, `.example`, `localhost`, no dot, IP literal): "Use a sender address on a real domain your SMTP
provider allows, usually the SMTP username. Addresses ending in .local, .test or .invalid are refused by
mail providers." Env values are not validated at start-up (the dev stack's mail catcher uses `.local`);
`.env.example`/`docker-compose.yml` are the dev stack and keep their value. The installer proposes the
SMTP username when it is an email address, otherwise `no-reply@<domain>` only for a domain.

**Tests.** Go: `prepare` validation table and username fallback; installer test prompts updated.

## F10 SMTP test failure is generic

**Root cause.** `apps/api/internal/mailsettings/settings.go:262-263` discards the send error.

**Decision.** Classify the error (pure function in the mail package): could not connect (DNS, refused,
timeout), secure connection failed (STARTTLS/TLS), sign-in refused (SMTP AUTH), sender refused (MAIL
FROM), recipient refused (RCPT TO), message refused (DATA). The message names the category, the next step
and the SMTP reply code when there is one ("The SMTP server refused the sender address (reply 550 5.7.1).
Use an address your provider allows you to send from, usually the SMTP username."). The server's free
text is never shown (it can echo addresses or account details). Error code stays `smtp_test_failed`.

**Tests.** Go unit table over wrapped go-mail errors.

## F11 Profile menu "Plan: Enterprise" on a Trial licence (real bug)

**Root cause.** `apps/web/src/components/IdentityBadges.tsx:62,77` shows `/meta`'s `edition`
(open/enterprise, the old edition model) as the plan.

**Decision.** Read the tier from `/api/v1/license` (readable by every verified member) and show
Community/Trial/Starter/Growth/Scale (plus "expired" when it is). The plan labels move to one shared map
(`lib/plans.ts`) used by the licence card too. User-visible "Tunnex Enterprise" strings
(`usersview.ts:139,207`, `Settings.tsx:1414`) say "not included in your current plan" instead. The
`isEnterprise` gating logic is untouched.

**Tests.** Web unit test for the menu label.

## F12 Healthy Network A reported as having no healthy gateway path (real bug)

**Root cause.** `apps/api/internal/nodes/service.go:3143` sets `site_link_down` on **every** site gateway
when the org's active transit hub is stale (`siteLinkHeadlineDown` is org-wide). With gw-b (the hub) down,
gw-a carries `site_link_down`, and `apps/api/internal/alerts/product_conditions.go:417-436` words it as
"Site Network A has no healthy gateway path".

**Decision.** Same alert key (`site.link_down`, "WireGuard site link down" in routing), two meanings
worded separately:
- a site with **no gateway reporting**: critical, "Site Network B has no gateway online"
  (dedup `site:<id>:link-down`, as before);
- a site whose own gateway is online but whose link is down: "Site Network A cannot reach Network B:
  no gateway is online there" (warning, because the cause is already raised as critical for B), or, when
  no other site is down, "Site Network A cannot reach other sites: the site-to-site link is down"
  (critical). Dedup `site:<id>:remote-link-down`.

**Tests.** Go: gw-a online + gw-b offline gives gateway offline (gw-b), site B no gateway online,
site A cannot reach B (warning); never "Network A has no healthy gateway path".

## F13 Alert emails are one bare line

**Root cause.** `apps/api/internal/alerts/webhook.go:117-118` sends `alertText` as plain text with subject
"Tunnex alert". The other product mails (invite, resend, reset, verify, MFA reset, account exists,
bootstrap) are already branded (`apps/api/internal/mail/template.go`); the SMTP test mail is bare.

**Decision.** One layout for all: the existing shell plus a heading. Alerts: subject
"[Critical] Gateway gw-b is offline · smoke.example.com" (resolved: "[Resolved] …"); body heading, the
condition in plain English (no signal keys), severity, resource, organization, server, "Since" in UTC
("2026-12-16 15:44 UTC"), and one "Open in console" button to `/alerts` (resolved: `/alerts?view=history`)
when the server address is public (omitted when it is local). Plain-text part mirrors it. The payload gains
`org_name` and `observed_at` at publish (additive for generic webhook receivers). Names are escaped; the
subject has control characters removed. The SMTP test mail uses the layout too. The Alerts page reads
`?view=`. Golden files per template, rendered from fixed inputs.

**Tests.** Go golden tests for every template (alert firing/resolved, test mail, and the existing ones).

## F15 App Access: bare "Application unavailable"

**Root cause.** `packages/apptransport/browser_origin.go:23` (gateway connector) answers an unreachable
origin with `http.Error(... "Application unavailable", 502)`; the app-proxy relays it as an ordinary
response (`apps/app-proxy/internal/proxy/handler.go:269`). The app-proxy's own error path
(`handler.go:277`) answers a failed connector with the 403 deny page. The console fallback
(`console_router.go:167`) is bare too.

**Decision.** The connector marks its own error responses with `X-Tunnex-Proxy-Error`
(`origin_unreachable` / `refused`) and strips that header from origin responses; its body is a minimal
inline-styled page. The app-proxy, **after authorization only**, turns a marked response (or, for older
gateways, a bare 502 whose body is exactly "Application unavailable") and its own connector failure into
a branded 502 page: the application's address, "The application isn't responding right now.", "Try
again" and "Back to My Applications" (Local Sharing: "Open Local Sharing"). The pre-authorization deny page
stays uniform (403, no reason). "Console unavailable" becomes a branded 503 page. Machine endpoints
(`/livez`, `/readyz`, `/metrics`) stay plain text. The app's display name is not on the route wire
(`authoritywire.AppProxyRoute`); adding it is a contract change left for later.

**Tests.** app-proxy: marked 502 becomes the branded page with status 502 and the link; deny page still
uniform. apptransport: error responses carry the marker; origin-set marker is stripped.

## F16 Server Access session ends with no reason shown

**Root cause.** The session reason is stored and served (`server_access_sessions.reason`,
`ServerSessions.tsx` details dialog), but (1) `apps/api/internal/serveraccess/browser.go:180-187` drops the
gateway's side: when the gateway stream ends or sends a frame with a reason, the session is recorded as
`terminal_closed` ("The terminal was closed"), which blames the user; (2) the Sessions table has no reason
column and a row click does nothing (details only behind the row menu).

**Trace (API → gateway → SSH target) and every silent end found.**
1. Browser websocket (`serveraccess/browser.go`): when the gateway stream ended, the session was recorded
   as `terminal_closed`, the person's own action. Now `gateway_closed` (or the gateway's bounded reason);
   `terminal_closed` only when the browser closed first.
2. Gateway channel attach (`http/server_access_agent.go:115`): every `Attach` refusal after the hijack
   (`browser_channel_missing`, `channel_already_claimed`, `session_ended`, binding/authority refusals,
   database errors) was dropped with a bare `return`; the browser then saw its socket close and the
   session was stored as "The terminal was closed". Now `AttachFailed` logs a WARN
   (`server_access_channel_refused`) and stores the refusal code on the session.
3. Gateway runtime (`apps/node/internal/serveraccess/runtime.go`): no failure was ever logged, and
   every failure that was not an SSH error (material refused, lease invalid, destination refused, the
   CONNECT channel back to the control plane failing) was reported as `failed` and stored as
   `gateway_closed`. Worse, a failed channel back to the control plane is a `*net.OpError` and was
   classified as `ssh_unreachable` ("the gateway could not reach the server"). Each gateway step now
   carries its own bounded result (`gateway_material_refused`, `gateway_lease_invalid`,
   `gateway_destination_refused`, `gateway_channel_failed`) with plain-English text, and the gateway logs
   `server_access_session_ended` with the step (WARN; INFO for a plain stream end). A gateway reporting a
   new result to an older control plane falls back to `failed`.
4. Every `end()` now logs `server_access_session_ended` with the reason (INFO for a person or a limit
   ending it, WARN otherwise); a refused terminal websocket logs `server_access_terminal_refused`.
No log line carries a target address, certificate, key or account secret.

5. A clean shell exit ends the gateway stream with no reason; it is recorded as the neutral
   `server_session_ended` (INFO), and a failure the gateway reports afterwards replaces it.
6. The browser terminal's teardown (which ends the session) no longer re-runs when the
   "can review sessions" permission value changes after mount.

**Demo symptom (not diagnosed from code alone).** A connection check stops right after the SSH handshake,
so "Connection checked" proves only gateway → SSH; a terminal additionally needs the CONNECT channel back
to the control plane and the attach. But a session that ends 0.1-1 s after the websocket opens is faster
than the gateway's 1 s desired-state poll plus material, SSH and channel, and the gateway logged nothing,
so the end most likely came from the control-plane side before the gateway acted (an authority/lease
refusal, or the browser's own end request). The old code very likely stored the reason; the Sessions
table simply never showed it. Read `reason` on the demo's latest `server_access_sessions` rows: with this
build the row shows it in words and the logs name it.

Sessions shows the reason in the row (under the status) and the server name opens the details.

**Tests.** Go: reason mapping on the API side, stage classification on the gateway side (a channel
failure is not `ssh_unreachable`), every new code has web text (`TestEveryServerAccessCodeHasWebText`).
Web: the row shows the reason and opens details.

## F17 Gateway agent far behind the control plane, shown healthy

**Root cause.** Remote gateways run as a plain `docker run` (`docs/deploy-cloud-gateway.md:5`: "not a
self-updater"). Only same-host gateways move with the control-plane upgrade. So v0.1.53 on the demo is
expected behaviour, and the Gateways list shows the version without comparing it.

**Decision.** Do not add a self-updater (a root container pulling and replacing itself is a security
change and its own story). Make it visible: the Gateways list shows "Update available · v0.1.53 → v0.1.66"
next to the version when the agent differs from the control plane, and a notice above the list with the
action ("Re-create the gateway container with the current image, keeping its state volume; see Update a
gateway"). The notice says older agents may not support newer features such as Server Access. A terminal pre-check
or hard refusal needs a terminal-protocol version reported by the agent; recorded as follow-up (no
compatibility table exists to refuse on without guessing). The smoke walk later showed v0.1.66 on both
sides still failing (F16), so the agent version was not that symptom's cause.

**Tests.** Web unit test for the version comparison and badge.

## F18 Browser SSH listener dead after a reboot (root cause of the demo Server Access failure)

**Root cause.** Demo sessions ended with `ssh_unreachable`. The automatic-setup unit written by
`packages/apptransport/bootstrap/helper.py` (init path, `write(UNIT, …)`) ran `sshd -D -f …` with only
`After=network.target` and `Restart=on-failure`. sshd refuses to start without `/run/sshd`; on Ubuntu 24.04
the system ssh is socket-activated, so nothing creates `/run/sshd` at boot. Setup created it once by hand
(`Path('/run/sshd').mkdir`), so the listener worked until the first reboot, then failed, hit the start
limit and stayed down, while the console kept showing the account as "Connection checked" from the
last check (the check does test the registered listener port, `server_access_servers.ssh_port`; its
result was simply stale). A re-run of setup on an already-set-up server (`ROOT.exists()` branch) never
touched the unit, so re-running did not fix it either.

**Decision.**
- One unit text (`unit_text()`): `Wants=`/`After=network-online.target`, `StartLimitIntervalSec=0`,
  `ExecStartPre=/usr/bin/install -d -m 0755 /run/sshd`, `Restart=on-failure`, `RestartSec=5`. Not
  `RuntimeDirectory=sshd`: systemd would delete `/run/sshd` under the system `ssh.service` whenever this
  unit stops. Nothing is loosened (the unit had no sandboxing directives before; sshd's own config is
  unchanged).
- Re-running setup is safe and repairs old servers: `ensure_unit()` rewrites only a unit carrying the
  helper's marker (anything else is refused as `setup_foreign_setup`), reloads systemd, and restarts the
  listener only when the unit changed or the listener is not running, so a healthy server's open sessions
  are not dropped. Accounts and keys are kept.
- A terminal whose gateway reports `ssh_unreachable`, `ssh_authentication_failed` or
  `ssh_host_key_mismatch` withdraws that account's "Connection checked" and stores the code as the
  server's `last_error`, so the console shows the problem without waiting for someone to re-run a check.
  This applies even when the browser side ended the session first (the gateway's report can only narrow
  access, never widen it).
- Words: `ssh_unreachable` reads "Could not reach the server's Tunnex SSH listener." with the next step:
  check `systemctl status tunnex-browser-sshd`; if it is not running, prepare setup again and run the
  new command (re-running is safe); otherwise open the listener port. The server panel adds that the
  listener uses its own port, not 22, and that listeners set up before this release could stop after a
  reboot on Ubuntu 24.04.

**Tests.** Go golden for the unit text (`bootstrap/testdata/tunnex-browser-sshd.service.golden`), a guard
that the unit is written from one place and that re-runs refresh it, a guard that the console's
downloadable helper equals the gateway's; DB-backed: an `ssh_unreachable` report withdraws readiness and
replaces the neutral session reason. `ensure_unit()` behaviour (refresh, no restart when healthy, restart
when dead, foreign unit refused) was exercised with stubs during the story. Web: the new wording.

---

## What product docs (tunnex-web) must change

- Access Events: denies are stored per packet; the console groups repeats of the same connection into one
  row with a count; a source sending more than 5 denies in one 5-second report is stored as one aggregated
  event.
- Enforcement: the confirm shows your rule count; full-tunnel devices are named right after enabling.
- Email delivery: sender defaults to the SMTP username; reserved domains are refused; test failures name
  the reason.
- Alerts: email layout and "Open in console"; site link alerts' two wordings.
- Gateways: how to update a remote gateway (re-create with the current image, keep the state volume);
  the Update available badge.
- Devices: desktop default names; rename is not available yet.
- Server Access: the listener runs on its own port; after upgrading, re-run setup on servers set up
  before this release (safe, keeps accounts) so the listener survives reboots.
