package licence

import (
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Manager answers "what is this deployment entitled to" — offline, from a signed key, or from nothing.
//
// ⛔ AN ABSENT LICENCE IS COMMUNITY, NOT A REFUSAL (founder-ruled). A deployment that upgrades into this
// code must not lose anything it can keep under Community: one gateway, one org, the complete Zero Trust
// engine, SSO sign-in (LIC-UX-1). What it loses is IdP directory sync and the ability to enrol a SECOND
// gateway or org — and it must SAY so rather than fail silently.
//
// ⭐ THE ZERO VALUE IS USABLE AND MEANS COMMUNITY. That is the fail-open default, and it exists in the same
// commit as the reader on purpose: the moment a capability starts asking a real question there must never
// be a window where nothing answers.
type Manager struct {
	mu sync.RWMutex
	// ⚠ THE PARSE IS CACHED. THE VERDICT IS NOT. Settings change on write; a licence expires on TIME, so a
	// verdict computed at load is wrong from the first second after expiry. Every read re-evaluates the
	// clock against the cached claims.
	//
	// Cost on the hot path: two int64 comparisons and an RLock. The signature check — the expensive part —
	// happens once, in Install.
	claims *Claims
	clock  Clock

	// ── the durable half (S12.1 follow-up) ────────────────────────────────────────────────────────────
	// ⛔ THE MANAGER WAS MEMORY-ONLY AND THAT WAS A LIVE DEFECT: an installed licence evaporated on the
	// next restart, and the first symptom a customer saw was a gateway refusing to enrol.
	store    Store
	ttl      time.Duration
	lastLoad time.Time
	storeErr error  // the store could not be read — the last good verdict is being served
	rejected string // a key IS stored and does not verify — Community is being served on purpose
	logger   *slog.Logger

	// withheld is TEST-ONLY: features NewTestManagerWithout removes from whatever the tier grants, so a
	// seam can still be proven to refuse after its feature moved into every tier (LIC-UX-1 moved SSO into
	// Community, and no real tier lacks it any more). ⛔ Always nil in production: nothing outside
	// testsupport.go writes it, and Install never touches it.
	withheld map[Feature]bool
}

// State is where a deployment sits on the degradation ladder.
type State int

const (
	// StateUnlicensed — no key. Community. Not an error and not a failure.
	StateUnlicensed State = iota
	// StateValid — a key, not expired.
	StateValid
	// StateExpired — past expiry, inside grace. ⛔ NOTHING STOPS. A warning is shown.
	StateExpired
	// StateLapsed — past expiry + grace. Gated capabilities stop; the VPN does not.
	StateLapsed
)

// GracePeriod is the 90 days after expiry during which everything keeps working.
const GracePeriod = 90 * 24 * time.Hour

// Install verifies a wire key and caches its claims. An error leaves the previous state untouched — a bad
// paste must never downgrade a working deployment.
func (m *Manager) Install(keys map[string]ed25519.PublicKey, wire string) (Result, error) {
	res, err := Verify(keys, wire)
	if err != nil || !res.OK {
		return res, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := res.Claims
	m.claims = &c
	return res, nil
}

// Status is the whole answer, evaluated against `now`.
type Status struct {
	State State
	Tier  Tier
	// ExpiresAt is zero when unlicensed.
	ExpiresAt time.Time
	// GraceEndsAt is when gated capabilities stop. Zero unless expired.
	GraceEndsAt time.Time
	// ClockWentBackwards is honest instrumentation, never a refusal.
	ClockWentBackwards bool
}

// Evaluate answers for a given instant. ⚠ PER READ — see the note on Manager.claims.
func (m *Manager) Evaluate(now time.Time) Status {
	// ⛔ A NIL MANAGER IS COMMUNITY, NOT A PANIC — and this is a safety property, not a convenience.
	//
	// Every consumer in this story already treats a nil manager as "no licence, Community entitlements",
	// which is the correct fail-open: an unlicensed deployment must keep the free product. Making the
	// RECEIVER honour that too means the fail-open cannot be lost by one construction site forgetting the
	// guard. Without it, a single unguarded field turns "this deployment has no licence" — the most common
	// state there is — into a 500 on the first request that asks.
	if m == nil {
		return Status{State: StateUnlicensed, Tier: TierCommunity}
	}
	// ⚠ READ-THROUGH, TTL-BOUNDED — AND IT RUNS AFTER THE NIL GUARD, WHICH IS NOT A DETAIL. It was written
	// above it and panicked every caller holding a nil manager: the refresh dereferences the receiver, so a
	// safety guard placed after the thing it guards is not a guard at all.
	//
	// Every replica re-reads the store rather than caching at boot: without this, persistence would only
	// convert "the licence dies on restart" into "the licence exists on some pods and not others", and a
	// gateway enrolment refused by one replica would succeed on the next.
	m.refresh(now)
	obs := m.clock.Observe(now)

	m.mu.RLock()
	c := m.claims
	m.mu.RUnlock()

	if c == nil {
		return Status{State: StateUnlicensed, Tier: TierCommunity, ClockWentBackwards: obs.BackwardJump}
	}

	// ⚠ A TIER THIS BUILD DOES NOT KNOW IS COMMUNITY, not everything. A licence naming an unknown tier is
	// one this build cannot honour, and the safe reading is the free tier.
	tier := Tier(c.Tier)
	if !KnownTier(tier) {
		tier = TierCommunity
	}

	exp := time.Unix(c.ExpiresAt, 0)
	st := Status{Tier: tier, ExpiresAt: exp, ClockWentBackwards: obs.BackwardJump}
	switch {
	case now.Before(exp):
		st.State = StateValid
	case now.Before(exp.Add(GracePeriod)):
		// ⛔ EXPIRED IS NOT LAPSED. Nothing stops here — the entitlement is unchanged and a warning is the
		// only difference. That is the ruling: a running VPN never stops, and no human is ever blocked.
		st.State = StateExpired
		st.GraceEndsAt = exp.Add(GracePeriod)
	default:
		st.State = StateLapsed
		st.GraceEndsAt = exp.Add(GracePeriod)
		// ⛔ AFTER GRACE THE GATED CAPABILITIES STOP, which is expressed by falling back to Community —
		// NOT by refusing. Existing gateways and orgs keep running; only enrolment is affected.
		st.Tier = TierCommunity
	}
	return st
}

// Has is the entitlement question every gated capability asks.
//
// ⚠ NEVER `if edition == "enterprise"`. This reads the ONE map, so moving a feature between tiers stays a
// one-line change.
func (m *Manager) Has(f Feature, now time.Time) bool {
	if m != nil && m.withheld[f] {
		return false
	}
	return Has(m.Evaluate(now).Tier, f)
}

// EnrolmentTier is the tier whose LIMITS apply to anything newly created right now (LIC-UX-1).
//
// ⛔ WHILE THE KEY IS VALID, IT IS THE KEY'S TIER. ONCE IT HAS EXPIRED — IN GRACE OR LAPSED — IT IS
// COMMUNITY. Never lower than Community, and never the expired tier.
//
// ⚠ THIS IS ONLY ABOUT ENROLMENT LIMITS, NOT FEATURES. During grace Evaluate still reports the paid tier and
// every paid capability keeps working; what an expired key no longer buys is GROWTH beyond what anyone may
// run forever with no key at all. That is docs/laws.md's create-time law applied to expiry: a temporary
// grant must not keep producing permanent things after it has ended — and an expired licence must never
// produce FEWER than no licence (before LIC-UX-1 it refused every device, agent and gateway, so a customer
// who took a trial ended up worse off than one who never did).
func (m *Manager) EnrolmentTier(now time.Time) Tier {
	st := m.Evaluate(now)
	switch st.State {
	case StateExpired, StateLapsed:
		return TierCommunity
	default:
		return st.Tier
	}
}

// GatewayCeilingNow is the number of gateways this deployment may ENROL. nil means unlimited.
//
// ⛔ AT ENROLMENT ONLY. Running gateways are never stopped, and an UPGRADE IS NOT AN ENROLMENT: a
// deployment already running three gateways keeps all three and cannot add a fourth.
// ⛔ RULED: `gw` IS AUTHORITATIVE WHEN THE KEY CARRIES IT. The tier map is the DEFAULT, not the answer.
//
// The alternative was to delete `gw` from the wire. Rejected, and the reason is commercial rather than
// technical: `gw` is resolved AT MINT precisely so a later band-table change cannot re-price a key already
// in a customer's hands. Deleting it would mean a customer's ceiling silently follows whatever the CURRENT
// build's map says — so shipping a release that lowers Growth from 20 to 15 would quietly take five
// gateways off every existing Growth customer, mid-term, without anyone deciding to.
//
// > ## ⭐ **A SIGNED KEY IS A CONTRACT. THE MAP IS THE PRICE LIST. WHEN THEY DISAGREE, THE CONTRACT WINS.**
//
// ⚠ AND THIS ENDS THE RENDER-FLOOR VIOLATION RATHER THAN LIVING WITH IT. Until now the key ASSERTED a
// ceiling — signed, attested, unrecallable — and the product ignored it. A claim that is cryptographically
// attested and operationally inert is worse than no claim: `gw: 20` shipped on a trial key and was true of
// nothing.
//
// ⚠ THE TWO CANNOT DRIFT GOING FORWARD, which is what makes trusting the key safe: the issuer computes
// `gw` from `BANDS[band].gateways` at mint, `BANDS` is the single source in that repo, and
// `band_agreement_test.go` pins it against the Go map by hand in both repos.
//
// ⛔ A KEY WITH NO `gw` FALLS BACK TO THE MAP. Keys minted before S12.1 carry neither `tier` nor `gw`; they
// read as Community, which is exactly what they could do when they were signed.
func (m *Manager) GatewayCeilingNow(now time.Time) *int {
	m.mu.RLock()
	c := m.claims
	m.mu.RUnlock()
	tier := m.EnrolmentTier(now)
	// ⚠ ONLY WHILE THE LICENCE IS VALID. Once it has expired (LIC-UX-1: in grace as well as lapsed) the
	// enrolment tier is Community and the signed ceiling goes with it — a contract that has expired is not
	// a contract.
	if c != nil && c.Gateways != nil && tier != TierCommunity {
		return c.Gateways
	}
	ceil, _ := GatewayCeilingFor(tier)
	return ceil
}

// OrgCeilingNow is the number of organizations this deployment may CREATE. nil means unlimited.
func (m *Manager) OrgCeilingNow(now time.Time) *int {
	c, _ := OrgCeilingFor(m.EnrolmentTier(now)) // LIC-UX-1: Community's limit once expired
	return c
}

// AllowsNewPrincipals reports whether a new device or AI agent may be created. ⭐ ALWAYS YES (LIC-UX-1).
//
// ⛔ AN EXPIRED LICENCE IS NEVER WORSE THAN NO LICENCE. Community has no device or agent limit, so neither
// does an expired or lapsed key. Until LIC-UX-1 this answered NO from the first second after expiry, and
// a customer whose trial ended could not add a laptop that a keyless install could add freely.
//
// ⚠ GATEWAYS ARE NOT ASKED HERE. They have a count, and after expiry that count is Community's ceiling —
// see EnrolmentTier and nodes.checkGatewayCeiling. A blanket refusal beside the ceiling would make an
// expired licence worse than Community again, which is the defect this replaced.
//
// The function is kept as the one named seam the device service asks, so a future ruling is one place.
func (m *Manager) AllowsNewPrincipals(now time.Time) bool {
	_ = m.Evaluate(now) // the store read-through still runs, as it did when this answered per state
	return true
}

// NewPrincipalRefusal is the expiry notice an operator reads when a NEW GATEWAY is refused because the
// licence has expired and the deployment is at Community's gateway limit. The caller adds the count.
//
// ⭐ It says what still works before it says what changed, because the first thing an operator needs is to
// know their fleet is fine — and, since LIC-UX-1, that devices and agents can still be added.
func (m *Manager) NewPrincipalRefusal(now time.Time) string {
	st := m.Evaluate(now)
	when := ""
	if !st.ExpiresAt.IsZero() {
		when = " on " + st.ExpiresAt.Format("2 January 2006")
	}
	n := 1
	if c, _ := GatewayCeilingFor(TierCommunity); c != nil {
		n = *c
	}
	unit := "gateways"
	if n == 1 {
		unit = "gateway"
	}
	return fmt.Sprintf("This licence expired%s. Everything already enrolled keeps working and nothing has "+
		"stopped. New devices and AI agents can still be added. New gateways now follow the free Community "+
		"limit of %d %s across the whole deployment. Renew the licence to enrol more.", when, n, unit)
}
