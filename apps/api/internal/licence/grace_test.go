package licence

import (
	"strings"
	"testing"
	"time"
)

// ⛔ THE GRACE LADDER, AND THE ASSERTIONS THAT MATTER ARE THE NEGATIVE ONES.
//
//	valid  → everything
//	expired (0–90 days) → paid capabilities STILL WORK. New gateways follow Community's limit.
//	lapsed  (90 days +) → paid capabilities stop. The VPN still does not.
//
// ⚠ A ladder is easy to test in the direction that reads well ("expired refuses!") and that direction is
// the half that cannot cause an outage. The half that CAN is "expired must not stop anything", and it is
// the half a plausible refactor breaks — collapse StateExpired into StateLapsed and every "it refuses"
// test still passes while every paying customer's directory sync stops adding people on the expiry date.
//
// ⭐ LIC-UX-1: AND AN EXPIRED LICENCE IS NEVER WORSE THAN NO LICENCE. Until LIC-UX-1 an expired key refused
// every new device, agent and gateway, so a customer who took a trial ended up with less than one who never
// did. Enrolment after expiry now follows Community exactly: devices and agents unlimited, gateways up to
// Community's ceiling.

const (
	graceExp    = 1_700_000_000 // the expiry instant used throughout
	oneDay      = 24 * 60 * 60
	graceLength = 90 * oneDay
)

func at(offsetSeconds int64) time.Time { return time.Unix(graceExp+offsetSeconds, 0) }

// ⭐ THE LOAD-BEARING ONE. During grace a customer keeps every capability they paid for.
func TestExpiredStopsNothingAtAll(t *testing.T) {
	m := withClaims("growth", at(0))
	for _, when := range []int64{1, oneDay, 30 * oneDay, graceLength - 1} {
		now := at(when)
		if got := m.Evaluate(now).State; got != StateExpired {
			t.Fatalf("+%ds: state = %v, want StateExpired", when, got)
		}
		if got := m.Evaluate(now).Tier; got != TierGrowth {
			t.Errorf("+%ds: tier = %v, want Growth — features must not change during grace", when, got)
		}
		if !m.Has(FeatSSO, now) {
			t.Errorf("+%ds: SSO STOPPED DURING GRACE", when)
		}
		if !m.Has(FeatIdpSync, now) || !m.Has(FeatMultiOrg, now) {
			t.Errorf("+%ds: a gated capability stopped during grace", when)
		}
	}
}

// ⛔ LIC-UX-1 — THE ONE THING EXPIRY CHANGES IS THE ENROLMENT LIMIT, AND IT FALLS TO COMMUNITY'S, NEVER BELOW.
func TestExpiredEnrolsLikeCommunity(t *testing.T) {
	m := withClaims("growth", at(0))
	if got := m.EnrolmentTier(at(-1)); got != TierGrowth {
		t.Fatalf("a valid licence enrols at its own tier, got %v", got)
	}
	if c := m.GatewayCeilingNow(at(-1)); c == nil || *c != 20 {
		t.Fatalf("a valid Growth licence enrols up to 20 gateways, got %v", c)
	}
	community, _ := GatewayCeilingFor(TierCommunity)
	for _, when := range []int64{1, 30 * oneDay, graceLength - 1, graceLength + 1, 400 * oneDay} {
		now := at(when)
		if !m.AllowsNewPrincipals(now) {
			t.Errorf("+%ds after expiry: a new device or agent was refused. Community allows them, and an "+
				"expired licence must never be worse than none", when)
		}
		if got := m.EnrolmentTier(now); got != TierCommunity {
			t.Errorf("+%ds after expiry: enrolment tier = %v, want Community", when, got)
		}
		if c := m.GatewayCeilingNow(now); c == nil || *c != *community {
			t.Errorf("+%ds after expiry: gateway ceiling = %v, want Community's %d — not the expired band, "+
				"and not zero", when, c, *community)
		}
	}
}

// ⛔ A SIGNED `gw` CEILING ON AN EXPIRED KEY IS NOT HONOURED EITHER. The contract is over; Community applies.
func TestExpiredKeyCeilingIsNotHonoured(t *testing.T) {
	m := withClaims("growth", at(0))
	m.claims.Gateways = ptr(20)
	if c := m.GatewayCeilingNow(at(-1)); c == nil || *c != 20 {
		t.Fatalf("valid: want the signed 20, got %v", c)
	}
	if c := m.GatewayCeilingNow(at(oneDay)); c == nil || *c != 1 {
		t.Fatalf("expired: want Community's 1, got %v", c)
	}
}

// ⚠ THE ONE STATE THAT IS NOT ON THE LADDER AT ALL. No licence is not a lapsed licence — Community is a
// product, not a punishment, and a deployment that never had a key must never be told one expired.
func TestUnlicensedIsNotOnTheLadder(t *testing.T) {
	m := &Manager{}
	if !m.AllowsNewPrincipals(at(0)) {
		t.Fatal("⛔ COMMUNITY CANNOT ENROL A DEVICE. The free tier was just turned off for everyone " +
			"who never bought anything — the exact opposite of the model")
	}
	if got := m.EnrolmentTier(at(0)); got != TierCommunity {
		t.Fatalf("no licence enrols as Community, got %v", got)
	}
	var nilManager *Manager
	if !nilManager.AllowsNewPrincipals(at(0)) || nilManager.EnrolmentTier(at(0)) != TierCommunity {
		t.Fatal("a nil manager must be Community, the fail-open default")
	}
}

// ⛔ AFTER GRACE: gated capabilities stop, the tier falls to Community — and that is the ONLY thing that
// changes. Nothing here touches a running tunnel, and nothing can: the manager has no data-plane reach.
func TestLapsedFallsToCommunityAndNoFurther(t *testing.T) {
	m := withClaims("growth", at(0))
	now := at(graceLength + oneDay)
	st := m.Evaluate(now)
	if st.State != StateLapsed {
		t.Fatalf("state = %v, want StateLapsed", st.State)
	}
	if st.Tier != TierCommunity {
		t.Fatalf("lapsed tier = %v, want Community", st.Tier)
	}
	if m.Has(FeatIdpSync, now) || m.Has(FeatMultiOrg, now) {
		t.Error("a paid capability survived the full grace period — the gate never closes")
	}
	// ⭐ LIC-UX-1: SSO sign-in is Community, so it survives a lapse and still admits new people.
	if !m.Has(FeatSSO, now) {
		t.Error("SSO stopped after a lapse — it is a Community capability since LIC-UX-1")
	}
	if c := m.GatewayCeilingNow(now); c == nil || *c != 1 {
		t.Errorf("lapsed gateway ceiling = %v, want the Community band (1)", c)
	}
	// ⭐ THE BOUNDARY, ASSERTED FROM BOTH SIDES — one second earlier is still grace.
	if m.Evaluate(at(graceLength-1)).State != StateExpired {
		t.Error("the last second of grace is not grace")
	}
}

// ⭐ THE NOTICE IS PRODUCT, NOT PLUMBING. An operator meets it at the worst possible moment and it must
// answer their only real question — "is my fleet down?" — before it says what changed.
func TestExpiryNoticeSaysWhatStillWorks(t *testing.T) {
	for _, when := range []int64{oneDay, graceLength + oneDay} {
		msg := withClaims("growth", at(0)).NewPrincipalRefusal(at(when))
		for _, want := range []string{
			"keeps working", "nothing has stopped",
			"New devices and AI agents can still be added",
			"free Community limit of 1 gateway", "Renew",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("+%ds: the notice never says %q:\n%s", when, want, msg)
			}
		}
		// ⛔ IT MUST NOT CLAIM DEVICES ARE BLOCKED. That sentence was true before LIC-UX-1 and is false now.
		if strings.Contains(msg, "cannot be enrolled until") {
			t.Errorf("the notice still says enrolment is blocked:\n%s", msg)
		}
		// ⛔ THE DATE, NOT THE WORD. "expired" alone is unactionable.
		if !strings.Contains(msg, "2023") {
			t.Errorf("the notice does not name the expiry date:\n%s", msg)
		}
	}
}
