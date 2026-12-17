# FAILOVER-FIX-1 decisions: a dead primary is never replaced (smoke finding F29)

Source: the launch smoke walk on smoke.tunnex.app, v0.1.67, Starter licence (2026-12-17), finding F29.
One story branch, `story/failover-fix-1`, from `origin/main` 69189e51f. Product principles held throughout:
no user confusion, security never weakened, plain English in the UI, features independent. Founder's rule:
a flow fix audits every page and state of the whole feature (here: gateway failover, the controller, the
hub-set API, the Failover tab, the overview card, audit and alerts) and lands in one PR.

Walk state: network A has `gw-a` (pin 1) and `gw-a-standby` (pin 2, other region, same VPC, so the same
network). The only witness is `branch-gw` in network "Branch office", which peers with both. At 04:23:45
UTC `docker stop tunnex-node` on `gw-a`. For 5+ minutes every `failover_tick` said `decision=none`, both
members `demoted=true`; the standby showed `age=1m40s stale stale_n=3 fresh_n=0`. Nobody took over, and the
Failover tab kept `gw-a` as "Primary" with "If it stays unreachable, a standby takes over within a minute."

---

## D1 Root cause: the controller judged an idle, living standby dead

**What the hypothesis got right and wrong.** The proposed cause was "an idle standby handshakes only on
rekey, so its handshake age passes the stale threshold". The log rules that out: the `age=` field is the
handshake age, 1m40s = 100 s, and the handshake window is `failoverStaleWindow = 240 s`
(`apps/api/internal/nodes/failover.go:49`). By handshake the standby was fresh. The verdict came from the
receive-progress rule (SSI-12), whose window is `rxStallWindow = 35 s` (`failover.go:56`). Persistent
keepalive is already 10 s on every site-link peer in both directions (`service.go:1554`, `:2022`, `:2026`,
`:2047`, `:2050`), so "add PersistentKeepalive" changes nothing.

**The real mechanism.** WireGuard resets a peer's persistent-keepalive timer on every packet it sends *or
receives*. With 10 s on both ends, whichever side fires first keeps the other side silent: one end sends a
keepalive every 10 s, the other sends nothing between rekeys. When `branch-gw` is the sender, its receive
counter for the standby freezes although the standby is alive. SSI-12 D7 (`silentNotDead`,
`apps/api/internal/nodes/service.go:1824-1834`) exists for exactly this: if the member's own current row
shows that witness's traffic arriving, the frozen counter is set aside and the handshake rule decides.

D7 looks the stalled witness up by key: `pubkey[w]` (`service.go:1829`). The controller builds that map
from the **hub members only** (`failover.go:250-255`, `pubkey[liveRows[i].ID]`). The witness is
`branch-gw`, a spoke, not a hub member, so `pubkey[w] == ""` and D7 never applies in the controller. The
other two callers build the map from **every** gateway (`GetHubSetView`, `service.go:1887-1891`; the
site-link health surface, `service.go:2984-2987`), so for them D7 works. Same pure function, different
inputs, two truths:

- the controller saw the standby stale in every "branch-gw sends" phase, fresh in the other phase (the
  20-40 s ages after a rekey), so the standby was demoted before the test and its fresh run never reached
  the 15-tick restore hold (`failover.go:156`);
- the Failover tab, served from `GetHubSetView`, saw the standby "Answering" and promised a takeover.

The existing D7 unit tests pass the witness key in the map (`ssi12_rx_liveness_test.go:110`), and the
DB-backed controller test seeds no receive columns, so nothing exercised this path through `failoverOrg`.

**Decision.** One helper `gatewayKeys(gws)` builds the key map from every live gateway, and all three
callers use it. The controller still rules only on `configured` members; the map is only how a witness
is named. `deriveMemberLiveness`'s comment states the map must cover every gateway.

**Candidates rejected.**
- *PersistentKeepalive on hub peers*: already 10 s both ways; the silence is caused by the reset-on-receive
  timer, not by a missing keepalive.
- *Count a standby fresh from its own control-plane heartbeat*: a gateway's report proves it reaches the
  control plane, never that its tunnel answers. That is a "ruling on its own report alone". D7 is safer:
  it uses the member's own report only to *excuse* a frozen counter, and only when that report shows the
  witness's packets arriving; the member must still answer rekeys within 240 s or it goes stale.
- *A dedicated liveness probe*: a new data path and protocol for a bug that is a wrong map. Not needed.

**Safety held.** No witness, no ruling (an unobserved member still holds its counters). A member is never
demoted or restored on its own report alone. The active order is one persisted list and only its head
carries ranges on the wire (`siteLinkGraphFrom`), so two primaries are impossible by construction.

**Tests.** Go (DB): `TestFailoverIdleStandbyStaysFresh` runs `failoverOrg` with the F29 shape (two hub
members in one network, one spoke witness in another; the witness's counter for the standby frozen, the
standby's own row hearing the witness): the standby is never demoted; then the primary's witness row
freezes and the primary stops reporting, and the standby becomes the active primary. On `main` this test
fails (the standby is demoted). Go (unit): `TestGatewayKeysCoversWitnesses`.

## D2 Every member demoted: the dead primary stays at the head

**Root cause.** `deriveActive` (`service.go:1348`) moves demoted members to the back in configured order.
When **every** member is demoted, the active order equals the configured order, so the dead `gw-a` stays
first. A demoted member is restored only after `failoverRestoreTicks` (15) consecutive fresh ticks
(`failover.go:156`). That hold exists so a recovering gateway does not pull traffic away from a healthy
one; when nothing healthy is carrying traffic, the hold only prolongs the outage. Any earlier false
demotion of the standby (D1, or a real short outage of the standby) therefore turns a later primary
failure into a full outage for up to 150 s or, if the standby keeps flapping, forever.

**Decision.** "Rescue restore" in `FailoverController.Step`: after the counters move, if no configured
member is left un-demoted, every demoted member with at least `failoverDemoteTicks` (2) consecutive fresh
ticks is restored at once. Freshness is still witness testimony only. When no member is fresh, nothing
changes (the order stays as configured and the UI says nobody can take over, D5). The restore is audited
as `hub_set.failback` with `condition: "no_hub_answering"` (D6).

**Tests.** Unit: `TestFailoverRescueWhenAllDemoted` (both demoted, standby fresh for 2 ticks → standby
heads the active order; with no fresh member nothing changes; with an acting member the 15-tick hold
still applies; silence never restores). Unit: `TestFailoverSplitBrainImpossible` (2000 random ticks of
fresh/stale/unobserved: the active order always holds each member exactly once, and a member unobserved on
a tick never changes state). A rescue also requires the member observed fresh on that very tick; counters
held through a silence are not testimony.

## D3 D7 kept excusing a dead member for 100 s

**Root cause.** D7 believes the member's own row while that row is "current", and current means updated
within `witnessCurrentWindow = 100 s` (`service.go:1774`). A stopped gateway's last row keeps
`stalled_reports = 0`, so for up to 100 s after it dies, D7 still says "it hears the witness" and the
handshake rule (240 s) decides. In the phase where the dead hub was the silent side, detection took
100 s + 20 s instead of about a minute.

**Decision.** The member's own row counts for D7 only while it is younger than `memberReportWindow`, two
default agent report intervals plus slack (`2 x 30 s + 5 s = 65 s`; the agent reports every 30 s,
`apps/node/cmd/agent/main.go:413`). A living gateway always has a row younger than that. Witness rows keep
the wider 100 s window (a witness is not the one being judged).

**Tests.** Unit `TestSilentNotDeadNeedsACurrentMemberRow`: a member whose own row is 70 s old no longer
excuses the frozen counter; 40 s old still does. The DB test of D1 also stops the primary in its silent
phase, so it needs D3 to promote.

## D4 The documented time was not the real time

**Root cause.** The tab said "about 55 seconds" (`stale_after_seconds` 35 + `demote_after_seconds` 20,
`failover.go:75-81`). A stall needs two consecutive witness reports with an unchanged counter
(`rxStallReports = 2`) and reports come every 30 s, so the evidence alone takes about 60 s from the last
packet, before the two 10 s ticks.

**Decision.** `stale_after_seconds` is served as the real evidence window,
`max(rxStallWindow, rxStallReports x agent report interval) = 60 s`, still derived from the constants (no
second set of numbers). The tab then says about 80 seconds. Expect 60-110 s from the moment a gateway
stops to the promotion, depending on where in the report cycle it stopped. Fallback is unchanged: 15
fresh ticks, about 2.5 minutes of steady handshakes.

**Tests.** `TestFailoverTimingDerivesFromControllerConstants` updated.

## D5 The Failover tab promised what the controller could not do

**Root causes.**
1. The served hub set never said which members the controller has passed over. `hubsetview.ts:94`
   guesses "demoted" only for the configured primary when a promotion is in effect; a passed-over standby
   looked like a ready standby.
2. `failoverNotices` (`hubsetview.ts:117-136`) emits "has not answered ... a standby takes over" for
   **any** stale member, including a standby: "gw-a-standby has not answered. If it stays unreachable, a
   standby takes over" is nonsense, nothing takes over a standby.
3. With D1 fixed the controller and the tab read the same liveness, and with D2 a fresh standby takes
   over whether or not it was passed over earlier, so "a standby is answering" is exactly the
   controller's condition for a takeover.

**Decision.**
- The hub-set API serves `demoted` (boolean) per member, from the persisted set (openapi `HubMember`,
  regenerated Go and TypeScript). The view model carries it as `passedOver`.
- The takeover notice is only about the **acting primary**: "pending" when another member is answering,
  otherwise "<primary> has not answered for N. No standby is answering either, so no gateway can take
  over until one answers again." (was "so there is nothing to promote").
- A stale standby gets its own notice: "<standby> has not answered for N. It cannot take over until it
  answers again."
- The role cell and the report panel mark a passed-over standby "Passed over" so the table matches the
  controller.
- "How failover works": "... is passed over and the next hub that is answering takes its place. ... If no
  other hub is answering, nothing changes until one does." The time in it is the served one (D4).
- Other surfaces of the same set: the Overview "HA Hub Set" card (`Dashboard.tsx` `HubSummary`) labels a
  passed-over standby "passed over" like the tab; the configured primary displaced stays "demoted", and
  when every member is passed over the head still reads "primary" with its not-answering tone, which is
  what it is. The Networks list's Gateways column (`sitesview.ts` `gatewayRoles`) reads the served
  verdict ("Not answering" for a stale member) and the acting role; with D1 that verdict is the
  controller's own, so it needs no change.
- No e2e spec asserts these strings (`e2e/tests/network-workspaces.spec.ts` only stubs an empty hub set).

**Tests.** Web unit (`hubsetview.test.ts`): a stale standby never yields a takeover notice; a stale
primary with only stale or unobserved standbys yields `no_standby`; a passed-over fresh standby still
counts as able to take over; `passedOver` mirrors the served flag. Wiring test text updated.

## D6 Audit and alerts

**Audit.** A demotion of a non-primary member was written as `hub_set.promotion` with
`condition: "primary_stale"` and the same old and new primary (`failover.go:340-345`). It now says
`condition: "standby_stale"` when the active head did not change; the action name is kept (the audit
view and its filters already know it). A rescue restore (D2) is `hub_set.failback` with
`condition: "no_hub_answering"` (read: no member was left acting when it came back, including the tick in
which the primary is demoted and the standby rescued together); a normal restore keeps `"recovered"`.

**Alerts.** No new alert kind. A dead primary already raises `gateway.offline` (critical) and
`site.link_down` while the acting primary is stale; the latter resolves when the standby takes over
(`siteLinkVerdictFrom`, `service.go:3032`). The promotion itself is on the audit timeline, linked from the
tab's "Standby promoted" banner. A separate "failover happened" alert would duplicate `gateway.offline`.

## D7 The tick log hid the evidence the verdict rests on

`logFailoverTick` printed the handshake age next to a verdict that came from the receive counter, which
is what sent the walk after the wrong threshold. Each member now also prints `silent=` (the age of the
evidence the verdict rests on).

---

## Live re-test on smoke

0. Before upgrading (old build): confirm D1 live. In the Audit Log look for a `hub_set.promotion` row
   dated before 04:23:45 UTC on 2026-12-17 whose `demoted` is the standby and whose `old_primary` equals
   `new_primary`. That row is the controller passing over the living standby. Precondition for the
   rest: `gw-a` was left stopped by the F29 walk; `docker start tunnex-node` on it and confirm both
   members report (Gateways page) before step 1.
1. Deploy this build to smoke. Clear the stale state first: both members are persisted `demoted=true`; the
   fixed controller restores every answering member within 2 ticks of the upgrade (`hub_set.failback`,
   `no_hub_answering`). Wait until both show `demoted=false`.
2. Baseline, 5 minutes, nothing stopped: every `failover_tick` shows both members `fresh demoted=false`;
   the `silent=` of the standby may sit at 1-2 minutes (its handshake age) while `fresh`. No
   `hub_set.promotion` rows. Failover tab: both "Answering", no notices.
3. `docker stop tunnex-node` on `gw-a`. Within about 60-110 s: one tick with
   `decision="demote=[<gw-a>] restore=[]"`; audit `hub_set.promotion` with `condition=primary_stale`,
   new primary = standby; the tab shows the standby as Primary, gw-a "Configured primary · demoted",
   "Standby promoted to acting primary". Devices reach network A again through the standby.
   Alerts: `gateway.offline` for gw-a; `site.link_down` only until the promotion.
4. `docker start tunnex-node` on `gw-a`. After its tunnel is back, about 150 s of fresh ticks, then
   `hub_set.failback` (`condition=recovered`) and gw-a is Primary again. The tab shows "is answering
   again ... after about 2.5 minutes" meanwhile.
5. Negative: stop `tunnex-node` on `gw-a-standby` only. Within about 60-110 s the standby is demoted with
   `condition=standby_stale`, gw-a stays Primary, the tab says "<standby> has not answered ... It cannot
   take over until it answers again." and never "a standby takes over".
6. Both stopped: the tab says "No standby is answering either, so no gateway can take over until one
   answers again." Start the standby: within about 20 s of its first fresh verdict it takes over
   (`hub_set.failback`, `no_hub_answering`).

## Out of scope (listed only)

- Report cadence is configurable (`TUNNEX_AGENT_REPORT_INTERVAL`); the timings assume the 30 s default,
  as `witnessCurrentWindow` already did. A gateway set to report slower than about every 60 s would lose
  the D7 excuse between its own reports (D3) and could be passed over while alive, the F29 symptom. The
  setting is undocumented for operators; making the windows follow a gateway's reported cadence is a
  separate story.
- A gateway pair in the same network still cannot watch each other (SSI-9 notice unchanged).
