# ALERT-UX-2 decisions: resolved alerts, rich chat messages, inline logo

Source: the live walk after SMOKE-FIX-1 F13 (branded alert mails). Branch `story/alert-ux-2` from
`origin/main` 21f6eb6d5 (v0.1.67). Product principles: no user confusion, security never weakened, plain
English, no internal keys or IDs shown, features independent.

Three problems remain:

1. A resolved mail reuses the trigger's content ("Gateway gw-b is offline", "Severity Critical", the
   offline description) with one line "This condition has ended".
2. Slack, Discord, Teams, Google Chat, PagerDuty and Opsgenie get the old one-liner
   `[critical] gateway.offline: Gateway gw-b is not reporting` (`alertText`, webhook.go), which shows the
   internal signal key.
3. Some mail clients list the inline logo as "1 attachment".

---

## D1 One view of an alert, rendered by every channel

**Root cause.** The mail builds its own wording (`alertCopy`, 7 of 27 keys) and every chat channel uses
`alertText`. Two vocabularies, one of them internal.

**Decision.** One function turns a delivery payload (plus the server host and the linkable console address
from `WithConsole`) into an `alertView`: title, plain sentence, severity, resolved flag, status ("Critical",
"Resolved (was Critical)"), resource ("Gateway gw-b"), organization, server, since / start / end, duration
line, console URL and colour. Email, Slack, Discord, Teams, Google Chat, PagerDuty and Opsgenie are each a
renderer of that view. The destination test (`dedup_key = tunnex.alert.test`) renders as "Test alert from
Tunnex" on every channel, not only mail.

## D2 Every condition key has trigger and resolved text

**Decision.** A catalogue (`alerts/copy.go`) gives each key in `Keys()` a trigger title, a trigger
sentence, a resolved title, a resolved sentence ("what is true now") and a duration word ("Offline",
"Down", "Failing"…). Titles use `{name}` (the resource name) and, for IPsec tunnels, `{slot}`. A table test
iterates `Keys()` and fails when a key lacks any of them, so a new key cannot ship without wording.

Resolved mail and chat: subject/title "[Resolved] Gateway gw-b is back online · cp.example.com", a green
"Resolved" status, body "<what is true now> No action is needed.", fields Status "Resolved (was Critical)",
Duration, Resource, Organization, Server, and "Open in console" to the alert history
(`/alerts?view=history`).

**Recoveries are claimed only when proven** (BKP-UX-3 D10, review R3):

- Backup and database keys carry the producer's own resolved sentence in the subject
  ("Backups are succeeding again." / "No longer reported: scheduled backups are off."). That sentence is
  the body. A sentence starting "No longer reported" gets the key's neutral title ("Backup failure alert
  closed"), never the recovery title ("Backups are succeeding again").
- Keys whose end does not prove a fix use honest wording: `agent.access_expiring` ("Expiry warning closed
  … the access was extended, renewed or has ended"), `agent.rotation_failed`, `gateway.policy_degraded`
  (also ends when the gateway goes offline, which raises its own alert), `device.posture_blocked`.
- `site.link_down` has two shapes (see D6 for the named variant): `health_kind = no_gateway_online` ("Site X has no gateway online" →
  "Site X has a gateway online again") and the remote side, dedup suffix `:remote-link-down` ("Site X
  cannot reach other sites" → "Site X can reach other sites again").
- One-off signals with an end time (`agent.mcp_approval_pending`, `ai.budget_threshold`,
  `ai.price_unknown`, `ai_workload.static_key_expiring`, `backup.restored`) close silently (OBS-ALERT-1
  D2) and never send a resolved message. They still get resolved text so the table is complete and a
  future change cannot send an empty message.

Trigger wording keeps the specific producer subject where it carries facts the catalogue cannot know (AI
budget percent, Kubernetes service count, static key days left, backup and database what-happened /
what-to-do): there the title is the catalogue title and the sentence is the producer subject.

## D3 Duration: first observed to resolved

**Root cause.** A scanner-resolved event is rebuilt from `alert_occurrences` by `ListFiringOccurrences`,
which does not read `first_observed_at`; `observed_at` is stamped at publish, so on a resolved event it is
the resolve time. The start was nowhere in the payload.

**Decision.** `ListFiringOccurrences` also selects `first_observed_at` and carries it on the event as a new
additive JSON field `first_observed_at` (omitted when unknown). The resolved message shows:

- Duration "Offline 19:12 → 19:13 UTC (1 min)": start = `first_observed_at` (when Tunnex first observed the
  condition, not when the gateway last reported), end = `observed_at` (the resolve time). When the two fall
  on different UTC days both dates are shown ("2026-12-16 23:58 → 2026-12-17 00:03 UTC (5 min)").
  Under a minute reads "under 1 min"; longer reads "2 h 5 min", "3 d 4 h".
- `database.unreachable` is opened and resolved at once; its window comes from the exact
  `unreachable_from` / `unreachable_until` fields.
- When the start is unknown (a delivery queued before this release, a legacy producer) the row is
  "Resolved at 2026-12-16 19:13 UTC". A made-up zero duration is never shown.

No migration: the column exists since OBS-ALERT-1 (0260). Generic webhook receivers see one new optional
field, `first_observed_at`.

## D4 Native rich formats per chat platform

All renderers use the D1 view. User-controlled strings (resource, organization, server, producer
sentences) are escaped for the target format; no signal key, resource ID, dedup key or secret appears in
any visible text. Colours: critical red `#D92D20`, warning amber `#F79009`, information blue `#2E90FA`,
resolved green `#12B76A`.

- **Slack** (incoming webhook): top-level `blocks` carry the header (plain_text, ≤150 chars) and the
  sentence (mrkdwn section, ≤3000); one `attachments[]` entry with `color` carries the facts section
  (≤10 fields, each ≤2000), the context line (Tunnex · server) and the "Open in console" button, only when
  the console is linkable. The colour bar exists only for blocks inside an attachment; keeping the header
  outside it means the top-level `text` ("[Critical] Gateway gw-b is offline · Acme") is only the
  notification fallback and the title is not printed twice. mrkdwn values escape `& < >` (so
  `<!everyone>` cannot be formed) and get a zero-width space after `* _ ~ \`` so a name cannot restyle
  the message.
- **Discord**: `content` is the short title line (≤2000), one `embeds[]` with title (≤256), description
  (≤4096), integer `color`, inline fields (≤25, value ≤1024), `url` only when linkable, `timestamp`
  (ISO 8601), footer "Tunnex · <server>"; total kept under 6000. `username: "Tunnex"` so the message is not
  sent as the webhook's default name ("Captain Hook"); no `avatar_url`, which would need a hosted image.
  Teams and Google Chat incoming webhooks take no sender name in the payload (the name is set where the
  webhook is created), so they carry none. `allowed_mentions: {"parse": []}` is what
  stops `@everyone`/`@here`/role pings; `\ * _ ~ \` | < [ ]` are backslash-escaped everywhere (no
  mention syntax, no masked links) and `- # >` at the start of a value.
- **Microsoft Teams**: message with one Adaptive Card 1.4: coloured status TextBlock, title, sentence,
  FactSet, `Action.OpenUrl` only when linkable. `wrap` is the boolean `true` (it was the string "true").
  Markdown characters (`* _ [ ] \``) get a zero-width space after them, a leading list/heading marker gets
  one before it, and `{{` is broken so a name cannot invoke a card function. Backslash escapes are not
  used: Teams does not reliably honour them and would then show the backslashes.
- **Google Chat**: `cardsV2` with `cardId`, header (title, subtitle = organization), one section of
  `decoratedText` widgets (top label + HTML-escaped text) and a `buttonList` "Open in console" only when
  linkable. The fallback is the top-level `fallbackText` (used for notifications) rather than `text`,
  because `text` would print the same line again above the card.
- **PagerDuty Events v2**: summary = plain title plus organization (≤1024), `source` = server host (or
  "tunnex"), `severity` as before, `custom_details` with the view's fields and sentence, top-level
  `links` [{href: console, text: "Open in console"}] when linkable. The resolve event is unchanged:
  routing key, `event_action: resolve`, same `dedup_key`.
- **Opsgenie**: `message` = plain title (truncated to 130), `description` = sentence plus the fields as
  lines (≤15000), `details` map of strings, `alias`, `priority`, `source: tunnex`. The close request is
  unchanged (same alias URL); its `note` is the resolved title and sentence.
- **Email** (D1 view as well): a coloured status dot and word ("Critical", green "Resolved") above the
  heading; the fact rows are Status, Since / Duration, Resource, Organization, Server ("Severity" is now
  "Status"). The dot is a character, not a sized box, so Outlook shows it.
- **Generic webhook**: the body is still exactly the stored event JSON, byte for byte. No `title`/`text`
  fields are added: receivers that build their own messages keep a stable contract, and the only change is
  the additive `first_observed_at` from D3.

Long values are cut at a rune boundary with "…" to respect each limit: the longest raw prefix whose
escaped form fits is kept, so a cut never splits an escape sequence.

## D5 Email logo listed as an attachment

**Root cause.** go-mail writes the logo part as `Content-Type: image/png; name="tunnex-logo.png"`,
`Content-Disposition: inline; filename="tunnex-logo.png"` and `Content-Id: tunnex-logo` (no angle
brackets; RFC 2392 requires `<tunnex-logo>`). Clients that cannot match the Content-ID to the
`cid:` reference, or that list every named part, show it as an attachment.

**Decision.** Keep the embedded logo; a hosted logo URL is rejected for the reasons recorded in
`mail/mail.go` and asserted by `TestLogoTravelsWithTheMessageAndIsNeverFetched` (default `http://localhost`
points at the recipient's machine, a remote image is an open-tracking pixel in the org's logs, and remote
images are blocked by default in Outlook and corporate gateways). The part is written with
`Content-Type: image/png`, `Content-Disposition: inline` (no filename) and `Content-ID: <tunnex-logo>`.
Applies to every product mail, not only alerts.

## D6 A healthy site raised as critical when another site's gateway stops (live on v0.1.67)

**Root cause.** With only gw-b stopped, healthy Network A got "Site Network A cannot reach other sites:
the site-to-site link is down" at **critical**. `gatewaySiteEvents` (product_conditions.go) names the
other site, as a warning, only when that site is already "down" (no gateway inside the 60 s
`ReportFreshnessWindow`). The site-link verdict comes from the WireGuard rx-stall evidence
(`rxStallWindow` 35 s, 2 reports, nodes/failover.go), which can arrive a scan **before** gw-b crosses its
offline window. On that first scan no site is down, so the remote side took the critical "other sites"
branch. Notifications are sent once per condition (cooldown per dedup key), so the later, correct warning
never reached anyone. SMOKE-FIX-1 F12 had kept "critical" for that branch.

**Decision.** A site whose own gateway reports is always a consequence: `site.link_down` with dedup
`site:<id>:remote-link-down` is always a **warning**. The critical alerts sit with the cause: gw-b's
`gateway.offline` and Network B's "has no gateway online". When the unreachable sites are known the
producer stores them in the field `unreachable_sites`. The title then names them in both states: "Site
Network A cannot reach Network B" and, once resolved, "Site Network A can reach Network B again" ("The
site-to-site link to Network B is up again."). The title is the one in the latest stored occurrence, so a
resolution names the site even when the first notice could not.

**Trade-off.** A transit failure where every gateway still reports (a tunnel or NAT fault) now raises
only warnings, one per site. A time-based escalation (still down after N minutes with no site down →
critical) needs the condition's age in the producer and is left for later.

**Tests.** The F12 test also asserts `unreachable_sites = Network B`. A new test has gw-b silent for 45 s
(link stall seen, offline window not yet crossed): both sites are warnings and name no site. Goldens:
`site_remote_trigger` and `site_remote_resolved` on every channel.

## Tests

- Table test: every key in `Keys()` has trigger and resolved title, sentence and duration word; titles
  render without `{`.
- Golden files per channel (email text, Slack, Discord, Teams, Google Chat, PagerDuty, Opsgenie) ×
  (trigger, resolved) for `gateway.offline` and `site.link_down`, plus a resolved backup with a neutral
  sentence.
- Escaping: names with `<`, `&`, `*`, `@everyone`, newlines in every format; Discord sends
  `allowed_mentions.parse = []`; no dedup key, resource ID or signal key in any rendered text.
- PagerDuty resolve body and Opsgenie close URL unchanged; generic webhook body byte-identical.
- Duration: same day, across midnight, unknown start, database window from fields.
- Mail: resolved golden regenerated (green status, resolved title, duration); logo part headers.
- DB-backed: `ListFiringOccurrences` returns `first_observed_at`.

## Docs (tunnex-web alerts.md)

Describe what each channel receives (rich message, colour per severity, green resolved message with
duration, "Open in console" only when the server address is public), that resolved messages say what is
true now and are not sent for one-off signals, the new `first_observed_at` webhook field, and that
Discord messages never mention anyone.
