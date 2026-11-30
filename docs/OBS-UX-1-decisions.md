# OBS-UX-1: Access Events and Audit Log that read as names, and say what they do not hold

Status: on `story/obs-ux-1`.

## Why

Alerts, Access Events and Audit Log were reviewed on `main` (0dd1ed4b) by using
the pages as an administrator and by reading the code. The security findings
were OBS-SEC-1 and the alert findings OBS-ALERT-1. This change takes what is
left: what a person reads on Access Events and Audit Log.

| # | Where | What is wrong |
|---|---|---|
| 1 | Access Events, Network | With Zero Trust off, which is the default, a gateway accepts tunnel traffic without logging it (`egress_linux.go`, the mesh branch). The page shows collectors as Active and an empty list that reads "No access events were recorded in the retained window." Nothing says that allowed connections are not recorded in this mode. |
| 2 | Access Events, Network | The destination is an address and a port, although the event names the resource. The reason is "rule: 01a20417". The gateway in the evidence is an id. |
| 3 | Access Events, Applications | The application is a shortened id. No column says who. |
| 4 | Access Events | No way to read one day. The only filters are denies and the source. |
| 5 | Access Events | Events are removed after the saved number of days or above the saved number of rows, whichever comes first. The page says neither. |
| 6 | Audit Log | The target is a shortened id ("agent · 01a2…1ac3b3cf"). |
| 7 | Audit Log | Many rows are titled with one verb: "Denied", "Consumed", "Requested", "Created". The action key under it is the only way to tell them apart. "Mcp", "Ai" and "Cli" are written as words. |
| 8 | Audit Log, one event | What happened (the tool, the server, the roles before and after) is inside a closed "Recorded details & IDs". |
| 9 | Both | Nothing can be taken out of the page. |
| 10 | Alerts | Network admin runs gateways, sites and IPsec and cannot open Alerts, where their failures are listed. |

## Decisions

### D1. Access Events says when allowed connections are not recorded

On Network events, when Zero Trust is off for the organization, one line above
the list: "Zero Trust is off. Connections are allowed without access rules and
are not recorded. Only connections blocked by an explicit deny are listed. Turn
on Zero Trust to record every connection." Under it an empty list reads "No
blocked connections are retained. Allowed connections are not recorded while
Zero Trust is off." instead of "No access events were recorded". The mode is read with the permission the
page already needs (`policy:view`). When the mode cannot be read the page says
nothing about it and stays as it is.

### D2. Network events name the resource and the gateway

- Destination: the resource's name, then the address and port, when the event
  names a resource that still exists. Otherwise the address and port, as before.
- Reason: "Allowed by an access rule" with the rule's destination in words where
  the rule still exists ("access rule to billing-db"); a rule that no longer
  exists reads "an access rule that was removed since". The rule id stays in
  Evidence.
- Evidence: the gateway's name next to its id.

Names are today's names, as the page already says for people and devices.
Resources and rules are read once per visit; when they cannot be read the page
shows what it showed before.

### D3. Application events name the application and the person

The Application column shows the application's name and links to it. A new
column shows the recorded person. An application or person that no longer exists
keeps the shortened id.

### D4. A date range on Network and Local Sharing events

"From" and "To" days, in the viewer's time zone, under More filters. The range
is applied to the time the control plane received the event, which is the order
the list is in; the label says "Received". No API change: the list is read from
the end of the "To" day and stops at the start of the "From" day.

The line under the two days ("Whole days in your time zone, by the time the
control plane received the event.") is a hint and is written in the secondary
text colour. Only a range that cannot be applied is written in the error colour.
The first release showed the hint in the error colour.

### D5. The page says how long events are kept

Under Collection health: "Events are kept for N days, up to M events. Above
that, the oldest are removed first." N and M are the organization's saved
values.

### D6. Audit targets are named

`AuditLogEntry` gains `target_name`: the current name of the target, resolved by
the server for the page being returned, in one query. Covered: device, agent,
gateway, resource, user group, agent group, site, Kubernetes cluster, MCP
profile, FQDN resource, workload API key, person and membership (the person's
name or email), organization. An invitation's target is already the invited
address.

- Only targets of the organization being read are named. The deployment feed
  names people and organizations only.
- A target that was deleted for good has no name; the console shows its kind and
  the shortened id, as before.
- Vault credentials and Local Sharing shares are not named by this: a personal
  credential is recorded without its title on purpose, and both have their own
  evidence views.

Console: "Agent · billing-agent" instead of "agent · 01a2…1ac3b3cf". Kinds read
as words ("AI policy", "MCP profile", "Access rule").

### D7. Audit titles say what was acted on

A title that would be one verb takes the words before it: "MCP tool approval
denied", "MCP tool call denied", "Device revoked", "Invitation accepted",
"Organization created". MCP, AI, API, CLI, SSO, FQDN, IPsec and Kubernetes are
written as they are everywhere else. Titles that already had a hand-written
label keep it; "Admin reset" becomes "Two-factor authentication reset by an
administrator". The action key stays under the title and in the filter.

### D8. An event opens with what was recorded

The recorded details are shown open, under the summary. Identifiers (event,
actor, target ids, the raw timestamp) stay behind "Recorded IDs".

### D9. Export as CSV

Audit Log and Network events get "Export CSV". It downloads the events that
match the filters in effect, newest first, up to 5,000 rows, by reading the same
API the page reads. When more match, the page says the file holds the newest
5,000 and to narrow the dates for the rest. Cells that a spreadsheet would run
as a formula are written as text. The member's own-activity view exports only
what that view shows, because the server decides that.

### D10. Network admin can open Alerts

Network admin gains `alerting:view`: the Alerts page, read-only, as an auditor
has it. Not `alerting:manage`: destinations, rules and delivery stay with owner
and admin.

## Found and not changed here

- "Observed" is the gateway's clock; order, the date range and retention use the
  time the control plane received the event.
- Application events: "Telemetry health: Counters unavailable" after a restart.
- Audit rows with no recorded actor (`node.enrolled`, `hub_set.membership`).
- No request id on audit rows.
- Filters are not kept in the address, except the audit target link.

## Verification

Go tests with a real database for D6 and D10 (`TUNNEX_TEST_DATABASE_URL`,
`apps/api/internal/http/obsux1_test.go`, `internal/rbac`), web tests for D1 to
D9 (`apps/web/test/obsux1audit.test.tsx`, `obsux1accessevents.test.tsx`).

Local results on 2026-11-29: the full `http`, `tenancy`, `rbac` and `db`
packages against a migrated database; web full suite (282 files); web
production build.

### Walk on the test deployment

2026-11-29, through the public address and the console, as a throwaway owner
and a throwaway network admin. The build was this branch merged locally with
OBS-ALERT-1, because the test database is already at its migration.

| Decision | Check | Result |
|---|---|---|
| D6 | Audit Log as the owner | targets read "Agent · support-bot", "Person · ...", "Gateway · gw-gcp", "User group · DataScience", "Workload API key · ..."; an invitation shows the invited address; AI policy, a deleted resource and a workload instance keep the shortened id |
| D7 | Titles | "MCP tool approval denied", "Invitation created", "Invitation resent" |
| D8 | Open the denied MCP approval | tool name, server name, endpoint and request id are shown open under "Recorded details"; "Recorded IDs" is closed |
| D9 | Export CSV on Audit Log with no filter | "Exported 193 events.", read in two pages; the file has the header and 193 rows |
| D2 | Network events of an organization with Zero Trust on | "→ MCP in front of backoffice DB · 172.30.0.10:9000", "Allowed by the access rule to MCP in front of backoffice DB"; Evidence shows "gw-gcp (id)" and the rule id; denies read "no matching grant" as before |
| D5 | Collection health | "Events are kept for 30 days, up to 100,000 events. Above that, the oldest are removed first." |
| D4 | Received from and to | two days with no events: "No matching events"; the day of the events: the list again |
| D9 | Export CSV on Network events | "Exported 407 events.", read in three pages, with resource and gateway names |
| D1 | Network events of a new organization, Zero Trust off | the Zero Trust line above an empty list |
| D10 | Network admin | Alerts is in the navigation; Active, History and Management open; Management says "Only owners and admins can change alert routing."; changing the delivery setting through the API answers 403 |

Changed after this walk: the empty list under the Zero Trust line no longer
repeats it; a membership event's target is resolved as the person it names
(the stored id is the person's); "Admin reset" got its title. Covered by tests.

Not walked: Application events with names (no application events on the test
deployment), the 5,000-row export limit, the deployment feed's target names;
covered by tests. The walk accounts are deactivated and the walk organization
is removed.
