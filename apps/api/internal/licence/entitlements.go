package licence

// ⭐ ONE MAP. TIER → FEATURE SET. AS DATA.
//
// ⛔ NEVER `if edition == "enterprise"`. The boundary between tiers is DATA so that moving a feature is one
// line here — and that property is the whole reason for the shape. The licensing model says the tier table
// may be revised in either direction as the market answers; a boundary encoded as control flow can only be
// rewritten, never revised. The build-tag split this replaces was exactly that: 25 tagged files and 40 web
// call sites, none of them movable without a refactor.

// Feature is a named capability. ⛔ NAMED PER CAPABILITY, NEVER REUSED — the same rule RBAC permissions
// follow, and for the same reason: a shared name makes two capabilities impossible to separate later.
type Feature string

const (
	// FeatAppAccess unlocks browser app access; organizations still opt in.
	FeatAppAccess Feature = "app_access"
	// FeatAgentJITAccess — expiring, owner-approved access grants for managed agents.
	FeatAgentJITAccess Feature = "agent_jit_access"
	// FeatMultiGateway — more than one gateway. ⚠ The COUNT is a band property, not a boolean; this only
	// says whether the tier may exceed the free ceiling at all.
	FeatMultiGateway Feature = "multi_gateway"
	// FeatMultiOrg — more than one organization.
	FeatMultiOrg Feature = "multi_org"
	// FeatSSO — SSO/OIDC sign-in (Google, Microsoft Entra ID, Okta, generic OpenID Connect), including JIT
	// account creation on first sign-in and domain auto-join. ⭐ IN EVERY TIER SINCE LIC-UX-1, Community
	// included. Kept as a named feature so the seams that read it stay, and moving it back is one line.
	FeatSSO Feature = "sso"
	// FeatIdpSync — IdP directory sync. ⚠ Its DEPROVISION half is not gated: a licence may stop granting
	// access, it must never stop removing it.
	FeatIdpSync Feature = "idp_sync"
	// FeatFQDNResources is the one-binary entitlement for resolver-backed FQDN
	// enforcement. It unlocks capability only; organizations still opt in.
	FeatFQDNResources Feature = "fqdn_resources"
	// FeatK8sClusterScopes unlocks approval-gated exact-child Kubernetes
	// governance. Organizations must still explicitly opt in; entitlement never
	// enables a scope or approves a membership.
	FeatK8sClusterScopes Feature = "k8s_cluster_scopes"
)

// Tier is what a licence grants. ⚠ Community is the no-key tier: holding no licence IS being Community.
type Tier string

const (
	TierCommunity Tier = "community"
	TierTrial     Tier = "trial"
	TierStarter   Tier = "starter"
	TierGrowth    Tier = "growth"
	TierScale     Tier = "scale"
)

// GatewayCeiling is the number of gateways a tier may ENROL. nil means unlimited.
//
// ⚠ AFTER A KEY EXPIRES (in grace or lapsed) THE ENROLMENT CEILING IS COMMUNITY'S, never the expired
// tier's and never lower — see Manager.EnrolmentTier (LIC-UX-1).
//
// ⛔ CHECKED AT ENROLMENT ONLY. A running gateway is never stopped — which is why the trial ceiling is 2 and
// not 20: a temporary grant of a create-time limit is a permanent grant of everything created under it
// (docs/laws.md). Two is what shows site-to-site and failover, and a ceiling we are content to leave
// running forever.
// ⛔ THE CEILINGS ARE UNEXPORTED AND REACHED ONLY THROUGH THE ACCESSORS BELOW.
//
// ⚠ AND THAT IS A NARROWER PROTECTION THAN IT LOOKS — said plainly rather than implied. Unexporting stops
// arbitrary code INDEXING the map with an arbitrary tier and acting on the number; it does NOT stop someone
// editing `TierTrial: ptr(2)` to `ptr(20)` because it looks inconsistent beside Growth. No API shape
// prevents a literal being changed.
//
// ⭐ WHAT ACTUALLY GUARDS THE NUMBER IS THE TEST THAT PINS IT WITH ITS REASON
// (nodes.TestTheBandsAreTheFoundersNumbers): a temporary grant of a create-time limit is a permanent grant
// of everything created under it, so 2 is what shows site-to-site and failover AND a ceiling we are content
// to leave running forever. Both halves must hold, and only 2 satisfies both.
var gatewayCeiling = map[Tier]*int{
	TierCommunity: ptr(1),
	TierTrial:     ptr(2),
	TierStarter:   ptr(5),
	TierGrowth:    ptr(20),
	TierScale:     nil,
}

// OrgCeiling is the number of organizations a tier may CREATE. nil means unlimited.
var orgCeiling = map[Tier]*int{
	TierCommunity: ptr(1),
	TierTrial:     ptr(1),
	TierStarter:   nil,
	TierGrowth:    nil,
	TierScale:     nil,
}

// ⭐ THE MAP. Moving a feature between tiers is one line.
//
// ⚠ COMMUNITY IS DELIBERATELY GENEROUS AND THAT IS THE STRATEGY, NOT AN OVERSIGHT: the complete Zero Trust
// engine, AI agents, Kubernetes, OpenVPN, posture, approval, MFA enforcement, Access Events, the
// full-retention audit log and — since LIC-UX-1 — SSO sign-in are all free. The moat is Community's
// generosity, not Enterprise's length — a thinner Community loses to NetBird, whose self-hosted edition is
// free with unlimited users.
var tierFeatures = map[Tier]map[Feature]bool{
	// ⭐ SSO SIGN-IN IS COMMUNITY (LIC-UX-1, founder-approved): Google, Microsoft Entra ID, Okta and generic
	// OpenID Connect, with JIT accounts and domain auto-join. DIRECTORY SYNC (FeatIdpSync) IS NOT — scheduled
	// group and user sync stays a trial and paid capability. See docs/LIC-UX-1-decisions.md D3.
	TierCommunity: {FeatSSO: true},
	// ⛔ THE TRIAL CARRIES DIRECTORY SYNC (founder-ruled). A trial exists to answer "does this work for us",
	// and for an enterprise buyer that question includes their directory. (It carried SSO for the same
	// reason; SSO is now in every tier, so that part needs no argument.)
	//
	// ⚠ AND THE REST OF THE TRIAL IS BOUNDED, BECAUSE IT IS A CREATE-TIME GRANT (docs/laws.md, the trial-band
	// law): whatever is created under it survives it. Its gateway band is 2 for that reason, and directory
	// sync stops ADDING people the moment the trial is no longer valid (idpsync.Service.mayProvision) while
	// it never stops removing them. ⚠ The old reasoning here — "SSO admission (JIT, domain auto-join) lapses
	// with the trial so free SSO is capped" — no longer applies: SSO is free, so nothing about it needs
	// capping.
	TierTrial:   {FeatAppAccess: true, FeatMultiGateway: true, FeatSSO: true, FeatIdpSync: true, FeatFQDNResources: true, FeatK8sClusterScopes: true},
	TierStarter: {FeatAppAccess: true, FeatMultiGateway: true, FeatMultiOrg: true, FeatSSO: true, FeatIdpSync: true, FeatFQDNResources: true, FeatK8sClusterScopes: true},
	TierGrowth:  {FeatAppAccess: true, FeatMultiGateway: true, FeatMultiOrg: true, FeatSSO: true, FeatIdpSync: true, FeatFQDNResources: true, FeatK8sClusterScopes: true},
	TierScale:   {FeatAppAccess: true, FeatMultiGateway: true, FeatMultiOrg: true, FeatSSO: true, FeatIdpSync: true, FeatFQDNResources: true, FeatK8sClusterScopes: true, FeatAgentJITAccess: true},
}

// GatewayCeilingFor is the number of gateways a tier may ENROL. nil means unlimited.
//
// ⚠ AN UNKNOWN TIER GETS COMMUNITY'S CEILING, NOT UNLIMITED — and closing that is most of why the accessor
// exists. `gatewayCeiling[unknownTier]` returns a nil *int, which this package reads as UNLIMITED: the most
// permissive possible answer for a tier this build cannot honour. A missing entry and "unlimited" are the
// same zero value, and only a function can tell them apart.
func GatewayCeilingFor(t Tier) (ceiling *int, known bool) {
	c, ok := gatewayCeiling[t]
	if !ok {
		return gatewayCeiling[TierCommunity], false
	}
	return c, true
}

// OrgCeilingFor is the number of organizations a tier may CREATE. nil means unlimited. Same unknown-tier
// rule as GatewayCeilingFor.
func OrgCeilingFor(t Tier) (ceiling *int, known bool) {
	c, ok := orgCeiling[t]
	if !ok {
		return orgCeiling[TierCommunity], false
	}
	return c, true
}

// KnownTier reports whether this build understands a tier name.
func KnownTier(t Tier) bool { _, ok := gatewayCeiling[t]; return ok }

// AllFeatures is every feature, for censuses and for the admin surface. Derived from the map so a new
// feature cannot be invisible to either.
func AllFeatures() []Feature {
	seen := map[Feature]bool{}
	for _, fs := range tierFeatures {
		for f := range fs {
			seen[f] = true
		}
	}
	out := make([]Feature, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	return out
}

// Has reports whether a tier includes a feature.
//
// ⚠ AN UNKNOWN TIER HAS NOTHING. A licence naming a tier this build does not know is not a licence for
// everything — it is a licence this build cannot honour, and the safe reading is the free tier.
func Has(t Tier, f Feature) bool { return tierFeatures[t][f] }

func ptr(i int) *int { return &i }
