# OBS-ALERT-1: alerts that are recorded, end, and close their incidents

Status: on `story/obs-alert-1`.

## Why

Alerts was reviewed on `main` (0dd1ed4b) by using the page as an administrator
and by reading the code. The audit-log findings of the same review are
OBS-SEC-1; wording on Access Events and Audit Log is OBS-UX-1.

| # | Where | What is wrong |
|---|---|---|
| 1 | Alerts, Active | Nine of the twenty signals never appear on the page: agent offline, denial spike, access expiring, rotation failed, configuration drift, MCP approval waiting, workload API key expiring, daily cost limit reached, model without a price. They are published without a resource, and the outbox records only events that carry one. With automatic delivery off, which is the default, they are dropped. Management says "Automatic delivery: Paused. Conditions remain recorded." |
| 2 | Alerts, Active | The same nine never end. Nothing compares them with the current state, so they could not be shown as active without staying active for ever. |
| 3 | Management, signals | "Device offline" can be subscribed to. Nothing publishes it. |
| 4 | PagerDuty, Opsgenie | A resolved event is sent as a new trigger. PagerDuty folds it into the open incident and leaves it open; Opsgenie opens it again. The text still reads "[critical]". |
| 5 | Scanners | One organization whose read or publish fails stops the alert scan for every organization after it, every minute. |
| 6 | Alerts, detail | "Occurrences" counts scans (one a minute, six a minute for IPsec), not incidents. "First observed" is the first time ever, not the start of the current incident. |
| 7 | Alerts, Active | Nothing on Active says that alerts are being sent nowhere. |

## Decisions

### D1. Agent conditions are reconciled like every other product condition

Agent offline, denial spike, access expiring, rotation failed and configuration
drift are read as one snapshot per organization and go through the product
condition scanner with their own key set. Each event names its agent as the
resource. A condition that is no longer observed is resolved, as a gateway
coming back already is.

Configuration drift keeps its immediate publish when a runtime reports an
error; the scanner reads the same stored error, so the alert resolves when a
later report carries none. Same dedup key, so one row.

### D2. One-off signals are recorded with the time they stop being current

MCP approval waiting, workload API key expiring, daily cost limit reached and
model without a price are things that happened, not states a scanner can
re-read. Each now carries a resource and `active_until`:

| Signal | Resource | Active until |
|---|---|---|
| MCP approval waiting | the agent | the request's expiry; closed at once when the request is approved, denied or cancelled |
| Workload API key expiring | the workload | the key's expiry. One row per key: the 3-day reminder replaces the 14-day one |
| Daily cost limit reached | the user group, workload or agent group | the end of that UTC day. A higher threshold closes the lower ones |
| Model without a price | the user group, workload or agent group | the end of that UTC day |

The resource kinds `ai_workload`, `user_group` and `agent_group` are new
(migration `0260_alert_occurrence_ai_resources`, API `AlertResourceType`). A
workload API key is listed under its workload. The end time is kept in the
alert's fields as `active_until` and is part of the delivered event.

Every minute the scanner closes recorded alerts whose `active_until` has
passed. Closing this way moves the alert to History and sends nothing: "Resolved:
group reached 80% of its limit" at midnight would be noise, and it is not what
happened.

### D3. "Device offline" is no longer offered

A laptop that sleeps is offline; a signal for it would fire for most devices
most nights. It is removed from the signals a rule can choose. The key stays
valid in the API so a stored rule that names it still loads; it never fires, as
before.

### D4. A resolved event closes the incident at PagerDuty and Opsgenie

- PagerDuty: `event_action: resolve` with the same `dedup_key`.
- Opsgenie: `POST /v2/alerts/{alias}/close?identifierType=alias`.
- Every destination: the text of a resolved event starts with `[resolved]`
  instead of the severity of the condition that ended.

### D5. One organization's failure does not stop the others

Sources skip an organization they cannot read, so nothing is inferred for it,
and continue. The scanner publishes for every organization it has a snapshot
for and reports the failures together at the end.

### D6. "Occurrences" counts incidents

The count goes up when a condition starts: first observed, or observed again
after it was resolved. "First observed" becomes the start of the current
incident.

### D7. Active says when alerts are sent nowhere

With automatic delivery off, or on with no destination, Active shows one line:
alerts are listed here and are not being sent, with a link to Management for
people who may manage alerts. Management's "Conditions remain recorded" is now
true for every signal and stays.

## Found and not changed here

- A condition that starts again inside the destination's cooldown is not sent
  again. Lifting the cooldown on resolve would send one message per flap.
- Turning automatic delivery off fails deliveries that were already queued.
- Delivery is one message per second for the whole deployment.
- Network admin cannot open Alerts, although the role runs gateways. A role
  change is the founder's decision.
- History is the latest state of each condition, ordered by severity, 200 rows.

- A workload API key that is rotated or revoked before it expires keeps its
  "expiring" alert until the old expiry.
- `0260` must not reach `main` after a higher-numbered migration: golang-migrate
  does not apply a lower number to a database already past it. Renumber on
  rebase if another change takes 0260 first.

## Verification

Go unit tests for D1 to D6 (`internal/alerts`, `mcptoolapproval`, `aigateway`,
`cmd/server`), database tests for the occurrence lifecycle on a session table
and on the real schema, a migration test for 0260 up, down and up
(`TUNNEX_TEST_DATABASE_URL`), web tests for D2, D3 and D7
(`apps/web/test/obsalert1.test.tsx`).

Local results on 2026-11-29: `alerts`, `agentruntime`, `mcptoolapproval`,
`aigateway`, `cmd/server`, `http` and `db` against a migrated database; web
full suite (279 files); web production build.

### Walk on the test deployment

Branch build `0800fc19` (API and web), 2026-11-29. Schema 260 after start, no
alert tick failures in the log.

| Decision | Check | Result |
|---|---|---|
| D1 | An agent of an existing organization that is offline | `agent.offline` is recorded with the agent as resource, automatic delivery off; it was never recorded before |
| D6 | The same alert after ten scans | "Occurrences" stays 1 |
| D1 | A recorded "agent offline" for an agent that is not offline | resolved by the next scan: "Resolved: ...", "condition no longer observed" |
| D2 | A recorded cost-limit alert whose `active_until` is in the past | moved to History by the next scan, no delivery, subject unchanged (no "Resolved:") |
| D2 | Cost-limit and API-key alerts with a later `active_until` | stay active |
| D2, D7 | Console, Alerts as an owner | Active: "Automatic delivery is off. Alerts are listed here and are not sent anywhere. Set up delivery in Management", the two AI Gateway alerts with their user group and workload; History: the two ended alerts |

The recorded alerts of the last four rows were written to the database for the
walk and removed afterwards; the scanner, the sweep and the console are the real
ones. Not walked: a delivery to PagerDuty or Opsgenie (no account), an MCP
approval answered, a real cost limit reached; covered by tests.
