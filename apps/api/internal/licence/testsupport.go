package licence

import "time"

// NewTestManager builds a Manager holding claims directly, bypassing signature verification.
//
// ⚠ EXPORTED ON PURPOSE, AND THE REASON IS THE POINT. The grace gates live in `nodes` and `devices`, not
// here, and a gate nothing outside this package can construct an expired licence for is a gate that gets
// unit-tested only where it was written — never where it fires. The alternative was to prove those gates
// by reading the source for a call, which is the shape-not-capability trap (docs/laws.md).
//
// ⛔ It mints no signature and verifies none, so it can never widen production: an unsigned Manager is
// only reachable by a caller that already had the claims. Install remains the only path from a wire key.
func NewTestManager(tier string, expires time.Time) *Manager {
	m := &Manager{}
	m.claims = &Claims{Version: 1, Tier: tier, Band: tier, ExpiresAt: expires.Unix()}
	return m
}

// NewTestManagerWithout is NewTestManager with some features WITHHELD, whatever the tier grants.
//
// ⚠ IT EXISTS FOR SEAMS WHOSE FEATURE NO REAL TIER LACKS ANY MORE. LIC-UX-1 moved SSO into Community, so
// every tier now has it — but the refusal seams (requireSSOAdmin, mayOnboard, and SSO-UX-1 D21's "a lapsed
// deployment can still turn sign-in off") are kept so moving SSO back stays a one-line change. A seam that
// cannot be exercised is a seam nobody knows still works; this keeps it provable.
//
// ⛔ Same rule as NewTestManager: no signature, so it can never widen production — and it can only NARROW.
func NewTestManagerWithout(tier string, expires time.Time, withheld ...Feature) *Manager {
	m := NewTestManager(tier, expires)
	m.withheld = map[Feature]bool{}
	for _, f := range withheld {
		m.withheld[f] = true
	}
	return m
}
