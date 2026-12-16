# LIC-UX-1 — an expired licence is never worse than Community; SSO sign-in is free

Branch `story/lic-ux-1`, from `main` 65a552825. Paper first, then tests, then code.

The plan structure is unchanged and founder-kept: Community, Trial, Starter, Growth and Scale, with their
gateway ceilings (1 · 2 · 5 · 20 · unlimited) and organization ceilings (1 · 1 · unlimited · unlimited ·
unlimited). Three founder-approved changes were asked for. Two are built. One (standby gateways) is not,
and §3 says why with code references.

---

## 1. Problem

1. **A customer who took a trial ended up worse off than one who never did.** `licence.Manager.
   AllowsNewPrincipals` (`apps/api/internal/licence/manager.go`) returned false in `StateExpired` and
   `StateLapsed`. Its callers refused every new device (`devices/service.go:709` →
   `checkNewPrincipalAllowed`), every new gateway or agent node (`nodes/service.go` `Enroll`), and every
   lifecycle claim mint (`nodes/lifecycle_claim.go:251,362`). A keyless Community install may add devices
   and agents freely and enrol one gateway. So the day a trial ended, the deployment could add nothing at
   all, not even a laptop.
2. **Redundancy is counted as growth.** A standby gateway counts against the gateway ceiling.
3. **SSO sign-in is paid.** `FeatSSO` is absent from Community (`licence/entitlements.go` `tierFeatures`).
   Community cannot configure Google, Microsoft Entra ID, Okta or OpenID Connect sign-in.

## 2. Decisions

### D1 — an expired or lapsed licence enrols like Community (BUILT)

| Principal | Valid key | Expired (in grace) or lapsed | Community (no key) |
| --- | --- | --- | --- |
| Devices | unlimited | **unlimited** (was refused) | unlimited |
| AI agents (devices of kind `agent`) | unlimited | **unlimited** (was refused) | unlimited |
| Gateways (and agent-kind nodes, same count) | the tier's ceiling | **Community's ceiling, 1** (was refused) | 1 |
| Running gateways, devices, agents | never stopped | never stopped | never stopped |

- **One derivation.** New `licence.Manager.EnrolmentTier(now)`: the evaluated tier while the key is
  valid; `TierCommunity` once it is expired or lapsed. Every enrolment consumer reads it:
  `nodes.Service.effectiveTier` (so `checkGatewayCeiling` in `IssueJoinToken`, `Enroll` and both
  lifecycle-claim mints), `Manager.GatewayCeilingNow`, and `/api/v1/license` `gateway_ceiling`
  (`http/license_handlers.go`). The console therefore shows the number the server enforces (1), not the
  expired tier's number. Features during grace are unchanged: `Evaluate` still reports the paid tier while
  expired, so SSO, directory sync rules and the rest behave exactly as before.
- **Same counting rule.** The count is `CountLiveNodes` (`db/queries/nodes.sql`): every unrevoked node on
  the deployment, across all organizations. Nothing new is counted or exempted. Example: an expired Growth
  deployment with 20 gateways keeps all 20 and cannot enrol a 21st; an expired trial with 0 gateways can
  enrol 1.
- **Devices and agents.** `AllowsNewPrincipals` now answers true in every state; it is kept as the one
  named seam the device service asks (`devices.checkNewPrincipalAllowed`), so a future ruling is one
  function, and its test pins "never refused because a licence expired".
- **Gateways.** The separate expiry refusal on node enrolment (`nodes.checkNewPrincipalAllowed`,
  error `licence_expired`) is removed; the ceiling check alone decides, at the Community number. A refusal
  is `403 gateway_limit_reached`, the code the console already handles (`CeilingUpgrade.tsx`).
  `licence_expired` had no consumer in apps/node, apps/cli or apps/web.
- **The words.** `NewPrincipalRefusal` becomes the expiry sentence an operator reads in the gateway
  refusal: what still works first, then the new limit, then the remedy. Console copy in `LicenceCard`
  (expired and lapsed) and `ceilingSentence` (Gateways page) says the same.

**Against `docs/laws.md` ("a temporary grant of a create-time limit is a permanent grant of everything
created under it").** Consistent. The law exists so that nothing beyond what we are content to leave
running forever is created under a temporary grant. After expiry the enrolment limit is Community's, which
is exactly what anyone may run forever with no key at all. Devices and agents were never limited in any
tier, so allowing them creates nothing a keyless install could not. The trial ceiling of 2 is still the
number that survives a trial, unchanged.

**Organizations follow the same derivation.** `tenancy.checkOrgCeiling` read the evaluated tier, so an
expired Starter key could create unlimited, permanent organizations for the whole 90-day grace, contrary to
`docs/licensing.md` ("you cannot add an organization" during grace) and to the rule that nothing beyond
Community's limits is newly created after expiry. `tenancy.effectiveTier`, `Manager.OrgCeilingNow` and
`/license` `org_ceiling` now read `EnrolmentTier` too; the refusal code stays `org_limit_reached` (the
CreateOrg funnel branches on it). Existing organizations are untouched. This is a tightening during grace
only; flagged for the founder in §6.

### D2 — standby gateways do not count (NOT BUILT; cannot be done safely in the current model)

The brief's own condition applies: *a standby only carries traffic when its primary is down, otherwise it
must be counted*, and *at most one uncounted standby per counted primary*. The current failover model
guarantees neither, and the role is set after enrolment where the ceiling is not checked.

**What a "standby" is today.** A gateway pinned into the org's hub set (`nodes.hub_priority`, set by
`nodes.Service.SetHubPriority`, `service.go:1920`) that is not first in the active order. The set is
`electSiteHubSet` (`nodes/service.go:1559-1589`): *every* pinned, capable gateway of the org, in any site.
The failover tick (`nodes/failover.go:238`) demotes a stale member and the next one becomes active.

**Finding 1 — no one-per-primary bound.** `electSiteHubSet` returns all pinned gateways, org-wide. Ten
pinned gateways are one active hub and nine "standbys". Nothing limits it.

**Finding 2 — a standby in another site carries traffic all the time.** The hub set is org-level, not
per-site (`migrations/0037_hub_set.up.sql`). A member in a different site is that site's carrier for its
LAN ranges (`siteCarriers`, `service.go:1505`; SSI-7b decisions). It routes that site's traffic while the
primary is healthy.

**Finding 3 — even a same-site standby is a live gateway.**
- OpenVPN: `widenedOVPNRoster` (`service.go:975`) puts every member's OpenVPN clients on every member, and
  the `.ovpn` lists every member as a `remote`. A client that reaches the standby first is served by it,
  concurrently with the primary.
- Sandbox transport stays on its admitted gateway and is not moved by failover (`service.go` ~795,
  "Sandbox transport stays on its admitted gateway").
- Per-gateway bindings are not hub-aware: a static WireGuard export for a device homed on a gateway before
  it was pinned keeps dialling that gateway (`SelfHomingNodes`, `service.go:1351`); IPsec connections,
  Kubernetes, server access and app access bind to a named gateway.
- Only the WireGuard device peers are warm on a standby (`widenedDevicePeers`, `service.go:941`, empty
  AllowedIPs). That one surface is not enough to call the gateway passive.

**Finding 4 — the bypass.** The ceiling is checked at enrolment only (`checkGatewayCeiling`), and a
gateway becomes a standby later, by pin. A gateway enrolled into a "standby slot" can then be unpinned,
moved to another site, or given an IPsec connection, and the ceiling never runs again. Closing that needs
new ceiling checks on pin, unpin, site bind, device transfer and every per-gateway binding. That is a
second gate on HA, which `docs/S12.1-licensing-decisions.md` §2.2 and §7.2 rule a defect ("two truths about
one fact"), and the list of bindings grows with every feature.

**Finding 5 — the trial law.** A trial is 2 counted gateways. With uncounted standbys, each counted
gateway brings one more that survives the trial forever. That is a change to the number we are content to
leave running, which needs its own founder ruling.

**What it would take** (a later story, needs founder decisions): a first-class standby role declared on
the join token (a schema change), one standby per primary in the same site, the role made immutable
except by swap with its primary, a standby that refuses to host OpenVPN clients, IPsec, sandbox,
Kubernetes, server access and app access until promoted, and a ceiling check on every transition out of the
role. Recorded in §6.

### D3 — SSO sign-in in every plan; directory sync stays paid (BUILT)

- **Data.** `FeatSSO` moves into `TierCommunity` in `tierFeatures`. `FeatIdpSync` stays Trial and paid.
- **Every gate is keyed on `FeatSSO`, checked:**
  - `http/sso_handlers.go` `requireSSOAdmin` — save, enable and test Google/Microsoft config
    (`SetSsoConfig`, `TestSsoProvider`) and the generic OIDC/Okta connections
    (`http/sso_connections.go:60,129,144`). Now passes for every tier.
  - `sso/service.go` `mayOnboard` — JIT account creation on first sign-in (`service.go:417`,
    `connections.go:360`) and domain auto-join. Now passes for every tier, including after a lapse.
  - Sign-in itself (`StartSsoLogin`, `SsoCallback`) was never gated, and the test that proves the absence
    stays.
  - Both functions are kept, with rewritten comments, so moving SSO back is still one line in the map.
- **Directory sync unchanged.** `idpsync.Service.mayProvision` (`idpsync/service.go:96`) still needs a
  valid key whose tier has `FeatIdpSync`. The idp-sync handlers keep `edition_required`. Okta connections in
  "directory managed" mode still need a synced membership, which needs directory sync.
- **Deprovisioning is still never gated.** Untouched.
- **The trial comment block** in `entitlements.go` is rewritten: the "SSO is a create-time grant, so
  admission lapses" reasoning no longer applies to SSO (it is free), and still applies to the rest of the
  trial (2 gateways, directory sync additions).
- **Console.** The SSO surfaces in `Settings.tsx` were gated on `meta.edition === "enterprise"`, and
  `editionName()` reports `open` for Community, so moving the data alone would have left SSO hidden. They
  now read the licence's `features` list (`"sso"`), the same way Agent JIT access already does. The
  "Single sign-on ... require an Enterprise plan" row shows only when the licence lacks `sso`, which today
  is never. `meta.edition` is left alone: it also gates the MFA-enforcement row, which is out of scope.
- **Not changed, on purpose.** `openapi.yaml` summaries and `ENTERPRISE_PATHS` (`web/src/lib/edition.ts`,
  no runtime caller) still list the SSO paths; the endpoints still declare `edition_required`, which stays
  true while the seam exists. Editing the spec would force regeneration in three clients for a comment.

## 3. Abuse analysis for D2 (outcome)

Uncounting a standby is safe only if all three hold: the role is bounded (one per primary), the role is
passive (no traffic while the primary is healthy), and leaving the role is checked. In the current model
none holds (Findings 1, 2-3, 4). Building D2 on the hub-set pin would let any customer exceed any ceiling
by pinning gateways, which the brief forbids. **Decision: not built. Standby gateways keep counting.**

## 4. Test plan

Go (`golang:1.26.12-bookworm`):
- `licence`: `EnrolmentTier` is Community for expired and lapsed, the tier otherwise; `AllowsNewPrincipals`
  is true in every state; `GatewayCeilingNow` is 1 while a Growth key is expired; `NewPrincipalRefusal`
  says what still works, the Community limit, and renewal; Community has `FeatSSO` and lacks `FeatIdpSync`;
  the trial keeps both; nothing else moved.
- `nodes`: an expired or lapsed key enrols at the Community ceiling (refusal is `gateway_limit_reached`
  and carries the expiry sentence); the old `licence_expired` refusal is gone from node enrolment; the band
  pin test unchanged.
- `devices`: device creation is not refused for an expired or lapsed key.
- `http`: tier census moves `sso` to Community; enforcement census keeps naming the `FeatSSO` seam;
  `requireSSOAdmin` passes for Community; the login path is still ungated; `/license` serves ceiling 1 for
  an expired Growth key.
- DB-backed suites of the touched packages against a throwaway PostgreSQL 16.

- `tenancy`: an expired (in-grace) Starter key is refused a second organization with `org_limit_reached`.

Web (vitest): Settings shows SSO configuration when the licence lists `sso` and hides directory sync
configuration without a licence, and hides SSO when the licence lacks it; `ceilingSentence` names the
Community limit for an expired licence. (LicenceCard copy is reviewed by eye, no test.)

## 5. What the website and docs must say afterwards

- **Community (free, no key):** 1 gateway, 1 organization, unlimited users, devices and AI agents (server
  agents enrolled as nodes share the gateway count, as today), and
  **SSO sign-in with Google, Microsoft Entra ID, Okta and any OpenID Connect provider, including creating
  accounts on first sign-in.** Directory sync is not included.
- **Trial, Starter, Growth, Scale:** everything in Community, plus more gateways (2 · 5 · 20 · unlimited),
  more organizations (Starter and up), and **directory sync** (Microsoft Entra ID, Google Workspace, Okta).
- **When a licence or trial expires:** nothing stops. Every gateway, device and agent keeps working. You can
  still add devices and AI agents with no limit. New gateways follow the free Community limit: you can
  enrol one only while fewer than 1 gateway is enrolled (counted across the whole deployment). Renew to
  enrol more. New organizations follow Community's limit of 1 too. Directory sync stops adding members from the day of expiry and keeps removing them (unchanged
  behaviour, `idpsync.Service.mayProvision` needs a valid key).
- **During the 90-day grace:** paid capabilities (App Access, FQDN resources, Kubernetes cluster scopes,
  existing extra organizations) keep working as before.
- **After the 90-day grace:** the deployment runs on Community. SSO sign-in keeps working and still adds new
  people on first sign-in.
- **A standby (failover) gateway counts as a gateway.** Do not claim otherwise.
- Remove the "if your licence lapses and you use SSO, every SSO-only user must reset a password" warning:
  SSO no longer stops.

## 6. Open items for the founder

1. **Standby gateways (D2)** — needs a first-class standby role (§2 D2, "what it would take") and a ruling on
   the trial number it implies.
2. **Organizations after expiry** — built to follow `EnrolmentTier` (Community's 1 from the day of expiry),
   which matches the brief's rule and the old doc. Before, an expired paid key could create organizations for
   90 days. Reverse in one line (`tenancy.effectiveTier`) if the founder prefers the old behaviour.
3. **MFA enforcement row** — the console says organization-wide MFA enforcement "requires an Enterprise plan"
   (`Settings.tsx`, `meta.edition`), while the server grants it in every tier (`NewMfaEnforceEdition`) and
   the tier map comment calls it free. Not touched here; it is a separate console fix.
