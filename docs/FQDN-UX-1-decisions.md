# FQDN-UX-1 — FQDN access: review findings and decisions

Status: decided 2026-12-14 (founder: "do recommended"). Branch `story/fqdn-ux-1` from main 648dba56.
One PR for the whole feature. Protocol: this paper, then tests, then code.

Why now: tutorial video 30 shows FQDN access end to end on the demo. The review found security gaps, flows that
cannot be undone, and states that tell the administrator the wrong thing. Product rules that decide every item:
no user confusion, security never weakened, features independent of each other, one-click upgrades.

Every finding below was read in code on 648dba56. Items marked **verify first** were reported by a sub-review and
must be reproduced in a test before they are changed; if the test shows no gap, the item is closed in the PR with
that test kept.

## Founder decisions

| # | Question | Decision |
|---|---|---|
| F1 | Deleting a hostname that has resolved before | **Archive.** The resource and its generation history stay for audit; the hostname is freed for a new resource. |
| F2 | DNS failure while access is live | **Bounded grace of at most 5 minutes**, only for resolver timeout or SERVFAIL. NXDOMAIN, an empty answer, or a changed answer set apply at once. After 5 minutes the grant is withdrawn (fail closed). |
| F3 | High availability | The grant is enforced on **every gateway of the site** that can carry the device's traffic, not only the resolving gateway. |
| F4 | Which answers may open access | **Only addresses inside the site's approved routed ranges.** An answer outside them opens nothing and the resource says why. |
| F5 | Several port sets per hostname | **Not now.** One port set per hostname resource; several is a later story. |

## Decisions

### Security

**D1 — Answers can never point at Tunnex's own addresses (C1).** Before an answer is accepted, refuse any address in
the device pool (the organization's assigned device addresses), gateway WireGuard tunnel addresses and pool VIPs, in
addition to today's refused ranges (metadata, loopback, link-local, CGNAT, multicast). Then apply F4: an answer
outside the site's approved routed ranges is dropped. For a resource on the AWS IPsec application path the approved
ranges are that connection's remote prefixes (`ipsec_aws_remote_prefixes`), as today; that path is not changed. If every answer is dropped the resource state is **Outside approved ranges**, with
the dropped addresses listed. Where: `fqdnresolver/lifecycle.go` answer filter, `policy/compiler.go` allow emission
(defence in depth: the compiler re-checks). Tests: a record pointing at a device tunnel IP, and one at an address
outside the routed ranges, compile no allow and show the state; an IPsec-path answer inside the remote prefixes is
still accepted.

**D2 — A gateway cut off from the control plane does not keep FQDN allows forever (C2).** FQDN-managed allow entries
carry an expiry: the D12 bound (the generation's last successful resolve + effective TTL, never more than 5 minutes
past a failure), so the gateway and the control plane withdraw at the same time. The gateway agent drops an expired
FQDN-managed entry and keeps every other entry.

Upgrade safety comes first, because the demo and walk gateways run agent 0.1.61. The control plane serves one policy
version to all agents and the hash covers the version (`policyspec/hash.go`, A-4). So the expiry field is emitted
only when the gateway reports a `max_policy_version` that knows it (the same gate records profiles use,
`fqdnresources/resolver_static.go:199-207`), and it is omitted from the wire and the hash otherwise. Test: an
old-version agent receives a byte-identical policy and hash; a new agent drops an expired entry and keeps the
others. The same rule (gated, byte-identical for old agents) applies to any new compiler output from D9, D10 and D11.

### Flows that cannot be undone

**D3 — Archive instead of delete (A1, F1).** Delete on a resource with history archives it: it disappears from
lists and pickers, compiles nothing, stops resolving, and frees the hostname (`UNIQUE(org_id,fqdn)` becomes unique
among non-archived rows). History stays readable from the audit log. A resource still used by a rule is refused with
the rules named, as today. Migration: written after this branch is rebased onto main with #168 merged, so it takes the number after #168's 0262.

**D4 — Editing after the first resolve (A2).** Changing hostname, ports or resolving gateway withdraws the active
generation and starts a new one, after the existing impact preview (which lists the rules that change). No rule
needs to be deleted first.

**D5 — Deleting a gateway or site that served FQDN DNS (A3, verify first).** The delete either succeeds (the
resolver config and generations bound to it are archived with it) or is refused with a plain sentence naming what
holds it. Never a raw database error or a 500.

### States that say the wrong thing

**D6 — Nothing resolves while FQDN access is off (A4).** Keep it that way (no DNS traffic before the administrator
turns the feature on), but say so: resource state **Waiting for FQDN access to be turned on**, with the button that
opens the enable dialog. The enable preview explains that rules become ready after the first resolve.

**D7 — One definition of "healthy" (A5).** The resource list uses the same eligibility as the policy snapshot
(`fqdnresolver/snapshot.go`): TTL expiry, revoked gateway, archived resource, feature off. The code comment that
claims they match becomes true, with a test that runs both over the same fixtures.

**D8 — Plain errors (A6).** `fqdnresources.writeErr` maps constraint and trigger errors to codes and sentences
(hostname already used, gateway not in this site, limit reached). No SQL text reaches the console.

**D9 — Two resolvers on one suffix, and records profiles (C6, records-DNS gap).** Saving a second profile for a suffix
that another active profile already serves is refused with both names. For a DNS-records profile, a hostname rule
also allows the device to query the gateway's DNS address (UDP/TCP 53) and delivers the zone to the client, so no
separate DNS rule is needed, the same as for a forwarding profile.

### Gateways, routes and failures

**D10 — Split-tunnel route to the answers (C3).** A split-tunnel device receives /32 (/128) routes for the accepted
answers of hostnames it is granted, as the IPsec path already does. With F4 these are always inside approved
ranges. Verify first that today's split-tunnel route set really lacks them, and that the desktop client applies
host routes from its config with no client change (`tunnex-desktop` `apps/helper/routereconcile.go`). If the
client must change, it is a separate repository and release: stop and tell the founder.

**D11 — Every gateway of the site enforces (C4, F3, verify first).** The compiler today enforces on the device's edge
gateway, the selected resolving gateway and the active hub. A test with an HA pair (active and standby in one site)
proves whether traffic through the standby is allowed after failover. If not, add every site gateway to the
enforcement set. Resolution stays on one gateway; if it is offline, another online gateway of the site resolves.

**D12 — Bounded grace on resolver failure (C5, F2).** On timeout or SERVFAIL the last good generation stays active
until the **earlier** of (its TTL expiry + 5 minutes) and (the first failure + 5 minutes). It never outlives
5 minutes after the failure, whatever the TTL (TTL is up to 1 hour and refresh runs at 80 % of it). Live sessions are
not flushed during the grace. Conntrack is flushed only when a grant is really withdrawn. Test with a 1-hour TTL and a
failure at refresh: withdrawn 5 minutes after the failure, not at TTL expiry.

### Console and roles

**D13 — Roles (U1).** The Zero Trust toggle inside the hostname dialog uses the caller's permission, not a
hard-coded one. A network admin sees it read-only with "An owner or admin turns this on". Fix the out-of-date text
on the resources page that says only owners and admins can manage FQDN resources.

**D14 — Limits match the server (U2).** Name 100 characters, label 60, enforced in every form, with the limit shown.

**D15 — Wording and guidance.**
- No internal words in the console: "generation" becomes "resolved addresses", "projection" goes, and rule UUIDs
  become rule names.
- The licence is checked before the enable button is offered. Without the feature, the row says which plan
  includes it.
- Zero Trust enforcement is shown as required for hostname access, with its state, wherever hostname access is set up.
- A site with no gateway says so, with a link to enroll one.
- Every resource state has a next step.
- The DNS modal locks while saving.
- The detail page gets Edit and Archive, readable times, and a link to the rules that use the resource.

**D16 — Documentation.** Update `docs/` and the website `fqdn-access.md`:
- DNS-records profiles, and the F4 range rule.
- Zero Trust enforcement as required.
- The roles.
- All limits: profiles, suffixes, endpoints, records, CNAME servers, 32 answers per hostname, 30 s TTL floor.
- Archive, and the states.
- "Add hostname access" is only for AWS IPsec connections.

## Not in this PR

- Several port sets per hostname (F5).
- Split DNS on the Linux client.
- HTTP Host or TLS SNI isolation. Out of scope by design; the dialog already says so.

## Proof

- Go tests per decision. DB-backed where the logic is in SQL (D1, D3, D5, D7, D9).
- Web tests for D6, D13, D14 and D15.
- Agent unit test for D2.
- A real-stack walk before push: local stack or test VMs, a records profile and a private web app.
  - Grant, reach the app.
  - Change the record.
  - Point it outside the routed range.
  - Archive and recreate the hostname.
  - Resolver failure during a live session.
- Then the demo for video 30.

## Additions (founder, 2026-12-14: "teenoo isi pr me fix krdo")

**D17 — Resolver failover (completes D11).** If the selected resolving gateway is offline (not reported within
the existing liveness window) or revoked, another online gateway of the same site that serves the same resolver
configuration resolves the resource, using the same DNS profile. The resource and its rules do not change. When the
selected gateway is back, it resolves again. IPsec-resolved and application-path resources stay on their own
gateway (unchanged). Test: two gateways in one site, the selected one goes stale, the other resolves and the grant
stays; grace (D12) still bounds any gap.

**D18 — Fewer policy pushes from the expiry (refines D2).** The expiry sent to a v17 gateway is the D12 bound rounded
UP to the next 5-minute boundary (Unix time). The policy hash then changes at most once per 5 minutes per resource
instead of at every refresh. A gateway that stays connected still loses the entry at the exact bound, because the
control plane removes it then. Only a gateway cut off from the control plane can keep an entry, for at most 5 minutes
past the bound. Test: two refreshes inside one window give the same expiry and the same hash, and the next window
changes it.

**D19 — The list agrees with enforcement on approved ranges (completes D7).** When the resources list and detail
decide "healthy", they apply the same D1/F4 answer check as the compiler, against the site's current approved ranges.
A resource whose active answers are all outside the ranges shows **Outside approved ranges** at once. One whose answers
are partly outside stays healthy and lists the refused addresses. The check uses the resolver's own answer-policy
function, not a copy. Test: approve a range, resolve, withdraw the range approval, and the list changes immediately
without waiting for a TTL.

## Walk findings (real walk 2026-12-14; founder: "krdo isi pr me fix")

**D20 — Records-profile wording (W1).** The resource form names a DNS-records profile as what it is
("DNS records profile <name> · matches <suffix> · N records"), never "On-premises resolver … 0 endpoints".

**D21 — One word for a ready resource (W3).** Every picker and badge shows the console's state labels (Ready,
Resolving, …), never the raw API value ("healthy").

**D22 — No internal words left (W4, W7).** The rule builder's access-scope text says what happens in plain words
(the hostname is looked up after you save; the rule allows traffic once the resource is Ready), without
"projects generation status". "The first lookup is running" says "first" only when the resource has never
resolved; otherwise "A new lookup is running".

**D23 — A profile change takes effect at once (W5).** Saving a DNS profile makes every resource bound to that
gateway and profile due immediately, instead of waiting for the 30-second retry.

**D24 — Edit names the rules it affects (W6).** When an edit to hostname, ports or gateway will replace the
resolved addresses, the form lists the rules that use the resource (names, not ids) before Save.

**D25 — Ready stays Ready while a new lookup replaces it (W8).** After a profile edit, a resource whose previous
addresses are still active shows Ready with "Updating…", not Resolving, because its access did not stop.

**D26 — A gateway without a public address says so (W2).** The enroll dialog explains that devices connect to the
gateway's public address and asks for it (or says how to add it later). A gateway that reports no endpoint shows
"No public address · devices cannot connect" in the Gateways list and on its detail, with the command to set
`TUNNEX_NODE_ENDPOINT`, instead of only "Not reported".

**D25 addendum (found while fixing).** A DNS-profile save retired the old resolver config, and the snapshot only
accepts generations of the active config, so every hostname on that gateway lost access until its next lookup.
An active generation from a replaced config now stays eligible until its replacement publishes, at most until the
earlier of its TTL and the replacement time + 60 s, and only while the new config still has a profile on that
gateway whose suffix matches the hostname. `updating` is set only for administrator-caused changes (config
version or hostname/ports/gateway), not for routine refreshes.
