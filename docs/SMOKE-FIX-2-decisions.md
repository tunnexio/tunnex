# SMOKE-FIX-2 decisions: launch smoke-walk findings (v0.1.67)

Source: the launch smoke walk on smoke.tunnex.app, v0.1.67 (2026-12-17), findings F23 and F24.
One story branch, `story/smoke-fix-2`, from `origin/main` 21f6eb6d5. Product principles held throughout:
no user confusion, security never weakened, plain English in the UI, features independent. Founder's rule:
a flow fix audits every page and state of the whole feature and lands in one PR.

Walk state that produced F24: gateway `branch-gw` (no site), new network "Branch office" with range
10.30.0.0/24; an existing network "Network B" already owns 10.30.0.0/24 (approved), its gateway revoked.

---

## D1 (F24d) Create network is not atomic: a refused range leaves a half-built network

**Root cause.** `apps/api/internal/sites/routedranges.go:181-273` (`RouteLAN`) composes four separately
committed service calls: `RegisterSite` (`sites/service.go:101`, own tx), `BindNode` (`service.go:179`,
own tx), `AddSubnet` (`service.go:137`, own tx), then `ApproveSubnet` (`service.go:411`). When the
disjointness validator refuses the approval, the first three have already committed. This was deliberate
(S8.5 #2, the "resume target": `routedranges.go:178-180`, the openapi `routeLAN` summary, and
`TestRouteLANResumeRetrySafe` asserts the site persists). In practice the operator sees an error and a
network they never asked for: site "Branch office" exists, `branch-gw` is bound to it, the range is
"pending". A retry with another name gets a second half-built network attempt refused by
`node_already_bound_to_site`-style surprises, and the hub set has already changed (the handler converges
on refusal, `http/site_handlers.go:181-186`).

**Decision.** `RouteLAN` becomes all-or-nothing: **one transaction**.
- The four steps run on one `*sqlc.Queries` bound to one tx, through tx-bound helpers extracted from the
  existing methods (`registerSiteTx`, `bindNode` (already tx-bound), `addSubnetTx`, `approveSubnetTx`). The
  public `RegisterSite`/`BindNode`/`AddSubnet`/`ApproveSubnet` call the same helpers, so the long path
  and the short path still share one body of code.
- The tx takes `LockDeviceKey` then `LockProviderRangeOrganization` first, before `CreateSite`, in the
  same order `ApproveSubnet` uses (no new lock order, no deadlock class).
- Success path unchanged: the same four audit events in the same tx, so `TestRouteLANByteIdentical`
  stays as it is.
- Refusal (overlap): the tx rolls back, so **no site, no binding, no pending range** is left. The refusal
  is still audited (outcome-not-error law), written outside the tx as `site.subnet_approval_refused`
  against a target that exists: the gateway's existing site on resume, otherwise the gateway (`node`)
  with `{cidr, overlap_class, overlaps, network_name}`. Nothing is silently dropped. The Audit Log already
  labels both target kinds by name ("Gateway · branch-gw", "Site · hq"), so the row reads correctly.
- Resume branch (gateway already in a site): the existing site and every pre-existing pending range stay
  untouched (`TestRouteLANResumeLeavesForeignPending` unchanged). A same-CIDR resume reuses the existing
  row; the existence check is a read **before** the insert, because a unique violation inside the single
  tx would abort it.
- Handler (`site_handlers.go:164`): converge only on success. On refusal nothing changed, so there is
  nothing to converge; the SSI-6 comment is rewritten to say so.
- Openapi `routeLAN` summary and the `RouteLAN` doc comment say "all or nothing" instead of "persist".

**Alternatives.** (a) Preflight only, keep the four commits: a concurrent approval between preflight and
approve still leaves the half-built network. Rejected. (b) Compensating deletes after a refusal: leaves
`site.created`/`site.gateway_bound` audit rows for a network that no longer exists and briefly publishes
a binding. Rejected. (c) Keep the resume target: it is exactly what the founder saw as broken.

**Tests.** Go (DB): `TestRouteLANResumeRetrySafe` is rewritten into `TestRouteLANRefusalLeavesNothing`:
a refused fresh attempt leaves no site, the gateway unbound, no subnet row, one refusal audit row; the
corrected retry creates exactly one site. New `TestRouteLANRefusalOnResumeKeepsSite`: a refused resume
leaves the existing site and its pendings exactly as they were and adds no row.

## D2 (F24a) Step 2 accepts an overlapping range

**Root cause.** `apps/web/src/pages/NetworkSetup.tsx:341-344` says "Tunnex validates it when you create
the network" and the Continue button (`:428-437`) only checks the fields are non-empty. The only
validator is server-side and runs at approve time (`sites/service.go:456-460`). There is no read-only way
to ask it.

**Decision.** A server-side preflight that reuses the one validator:
`POST /api/v1/organizations/{orgId}/routed-lans/check` with `{cidr, node_id?}` (`site:manage`, the same
permission as the create; read-only, writes nothing, no audit). It runs `admissibleRange`, then
`subnetguard.Collect` + `subnetguard.Check`, exactly the input set approval uses, and answers
`{ok, code?, message?, conflict?: {kind, range, network_id?, network_name?, same_range}}` (`kind` is a
plain string, not an OpenAPI enum: an enum with values such as `unknown`/`reserved` collides with other
generated Go constants and renames them). A conflict
with an approved range is resolved to its owning network through `ListSiteSubnetsForOrg` + site names.
If `node_id`'s gateway already belongs to a network that already has exactly this range approved, the
answer is `ok` (creating would be a no-op resume). JS still never computes disjointness itself (the
one-validator rule in `sitesview.ts:221`).

The wizard's Continue on step 2 asks the check for the current (gateway, range) and only moves to Review
when it says `ok`; otherwise it stays on step 2 and shows the server's plain sentence under the range
field. Changing the range or gateway clears the answer. If the check itself cannot be reached, the step
says so and lets the operator continue (the create is still validated and is now all-or-nothing, D1).
The hint becomes "The range must not overlap another network, the device addresses or a cloud VPN.
Tunnex checks it when you continue."

**Alternatives.** Check in JS against the listed networks: misses the device pool, Kubernetes service
ranges and IPsec reservations, and breaks the one-validator rule. Rejected. Check only at Review: the
operator would fill in the egress questions first and then go back. Rejected.

**Tests.** Go (DB): `TestCheckRouteLANRange` (free range ok; overlap names the network; exact range sets
`same_range` and the network id; the device pool; inadmissible range; own-site exact range ok). Web:
step 2 calls the check, a conflict keeps the wizard on step 2 with the message, `ok` moves to Review.

## D3 (F24a) Exact same range as an existing network: offer to add the gateway to it

**Root cause.** Same as D2: nothing in the wizard knows which network owns the range.

**Decision.** When the check answers `same_range` with a network id, and the chosen gateway is not in a
network yet, the step-2 message is followed by a button **"Add <gateway> to <network> instead"**. It
calls the existing `POST /sites/{siteId}/bind` (multi-gateway sites are allowed since migration 0037;
the handler converges the hub set). The finished screen is titled "Gateway added" and reads "<gateway> is
now a gateway of <network> and carries its range <cidr>. Its role in the network is shown on the
network's Gateways tab." (the hub election decides primary or standby; the wizard does not guess). A gateway
that is already in a network is not offered the button (the bind would be refused with
`node_already_bound_to_site`); the message alone applies. Nothing is offered for a partial overlap.

**Tests.** Web: exact-range conflict shows the button and posts the bind with the gateway's id; a partial
overlap shows no button.

## D4 (F24b) Review lists an overlapping network as a link target

**Root cause.** `NetworkSetup.tsx:103-114` lists every other network's approved ranges and
`siteLinkExposure` (`lib/sitelinkview.ts`) names all of them as networks this range will link to,
including one that owns the same range.

**Decision.** With D2 an overlapping range never reaches Review, so the list is truthful by
construction. As a display guard (not validation), `siteLinkExposure` drops ranges that overlap the new
range, so the Review can never name an overlapping network as a link even if one appears between the
check and the Review (it would be refused at create, D1). The check is a plain IPv4 prefix comparison
for display only; the server stays the authority.

**Tests.** Web unit: `siteLinkExposure` with an overlapping peer range omits it.

## D5 (F24c) Raw server text: "site_subnet", "approval refused", "(roadmap)"

**Root cause.** `apps/api/internal/sites/service.go:494-495` builds the refusal from the internal class
name (`string(refusal.Class)`), lowercase, and offers "subnet-mapping (roadmap)". The console renders
API refusals verbatim (`NetworkSetup.tsx:150`, `Sites.tsx:725`, `Sites.tsx:1927` via `disjointRefusal`).
The same pattern prints internal class names at `apps/api/internal/k8s/service.go:315` (cluster service
range) and `apps/api/internal/devices/service.go:1452` (device pool resize).

**Decision.** One describer in `subnetguard` (`Describe(Overlap) string`) maps each class to words:
"the device address range", "a Kubernetes cluster's service addresses", "a cloud VPN's remote range",
"a cloud VPN's tunnel addresses", "a cloud VPN's outer addresses", "a reserved range". For a site range
the caller names the network. The approval refusal becomes, for example:

- "10.30.0.128/25 overlaps 10.30.0.0/24, the range of the network Network B. Choose a range that does not
  overlap, or change the range of Network B first."
- exact range: "10.30.0.0/24 is already the range of the network Network B. Choose a different range."
  (the console adds the "Add <gateway> to Network B instead" action from the structured check, D3)
- pool: "10.99.0.0/25 overlaps 10.99.0.0/24, the address range Tunnex gives to connected devices. Choose a
  range that does not overlap."

The error code `subnet_not_disjoint` and the audit metadata (`overlap_class`, `overlaps`) are unchanged
(they are machine fields). No "roadmap", no internal names. The k8s and pool-resize messages use the
same describer, codes unchanged. `disjointRefusal`'s fallback sentence is rewritten to match.

**Alternatives.** Map the text in the web client: the API is used by the CLI and scripts too, and the
web renders refusals verbatim by design. Rejected.

**Tests.** Go unit: `subnetguard.Describe` for every class. Go (DB): the approval refusal message names
the network and contains neither `site_subnet` nor `roadmap`. Web: `sitesview.test.ts` updated.

## D6 (F24 audit) Every other entry point of the flow

Audited, one fix each:
- **Site-to-site "Add a network"** (`components/ConnectionChooser.tsx:57`) embeds `NetworkSetup`, so
  D2-D4 apply; nothing separate.
- **Sites "Route a LAN"** (`pages/Sites.tsx:680`) posts the same `routed-lans`. It runs the same check on
  submit before creating; a conflict shows the server sentence and, for an exact range, the same "Add
  <gateway> to <network> instead" action. The create is atomic (D1).
- **Site detail "Add a range"** (`pages/Sites.tsx:1283`) advertises a pending range on an existing
  network. It runs the check (no gateway context) first; an overlapping range is not added and the
  sentence says why (before, it was added as pending and could never be approved).
  Ranges a gateway advertises by itself still arrive as pending for review; that path is unchanged.
- **Ranges tab approve** (`pages/Sites.tsx:1915-1932`) shows the server sentence (D5).
- **API error mapping**: `subnet_not_disjoint` stays 409 with the plain sentence; inadmissible ranges keep
  their existing plain messages (SSI-1); `apiErrorMessage` renders them unchanged. `site_name_taken` now
  says "a network with that name already exists" (the console calls sites networks), code unchanged. The
  check endpoint's own bad-input answer is "Enter the range as an IPv4 CIDR, for example 10.20.0.0/24."
- **Tests.** Web (`siteswiring.test.tsx`): Route a LAN with a refused check shows the sentence and posts
  only the check; an exact-range refusal offers "Add <gateway> to <network> instead" and posts the bind,
  never `routed-lans`; Add a range with a refused check posts only the check. Go: the k8s overlap test now
  asserts the plain wording.
- **Same validator, other features**: the Kubernetes service-range refusal (`k8s/service.go:315`) and
  the device pool resize refusal (`devices/service.go:1452`) printed the same internal class names; they
  use the shared describer too (codes `vip_range_overlap` / `illegal_resize` unchanged).

## D7 (F23) Revoked gateways count in the sidebar and "Needs attention"

**Root cause.**
- Sidebar: `apps/web/src/lib/navcounts.ts` `gatewayTotalFrom` counts every node row
  (`rows.length`), revoked included, so it said 3/2 while the Gateways page banner and the licence footer
  (both from the server's live count, `db/queries/nodes.sql` `CountLiveNodes`: `revoked_at IS NULL`)
  said 2 of 2.
- Overview: `apps/web/src/pages/Dashboard.tsx:286-310` (`GatewayHealth`) builds `issues` as every row
  whose tone is not ok, and `gatewayHealthRow` (`lib/healthview.ts:190`) gives revoked a neutral tone, so
  a deliberately revoked gateway is listed under "Needs attention" and in "Review 1 affected gateway".
  The unattributed count also includes revoked rows.

**Decision.** A revoked gateway is retired, never a problem and never a used slot.
- `gatewayTotalFrom` counts non-revoked rows only; its comment says it matches the live count the
  ceiling uses.
- A pure `gatewayHealthSummary(nodes)` in `lib/healthview.ts` returns healthy / unhealthy / revoked
  counts, the attention groups (revoked excluded) and the unattributed count (revoked excluded).
  `GatewayHealth` renders it: the distribution keeps its Revoked slice (informational, "Includes
  revoked"), "Needs attention" and the review link only count live problems; healthy is computed
  explicitly, never as total minus issues. This matches the Gateways page, whose "Needs attention" tab
  already excludes revoked. The Overview "Waiting for you" line's "no recorded owner" count
  (`Dashboard.tsx:228`) excludes revoked gateways too; its unhealthy count already did.

**Tests.** Web unit: `gatewayTotalFrom` ignores revoked rows; `gatewayHealthSummary` with one healthy,
one revoked and one degraded gateway gives 1 attention item and 1 healthy.

---

## Out of scope (listed only)

- None found beyond F23/F24 in this walk slice.
