package licence

import "testing"

// ⭐ SSO SIGN-IN IS IN EVERY PLAN; DIRECTORY SYNC IS NOT (LIC-UX-1, founder-approved).
//
// Before LIC-UX-1 SSO was a paid capability that the trial carried, bounded by letting admission (JIT
// provisioning and domain auto-join) lapse with the trial. SSO is now Community, so that bound no longer
// applies to SSO. It still applies to the rest of the trial: its gateway band and directory sync additions.
//
// See docs/LIC-UX-1-decisions.md D3.
func TestSSOIsInEveryPlanAndDirectorySyncIsPaid(t *testing.T) {
	for _, tier := range []Tier{TierCommunity, TierTrial, TierStarter, TierGrowth, TierScale} {
		if !Has(tier, FeatSSO) {
			t.Errorf("⛔ %q does not carry SSO sign-in. LIC-UX-1 made it a Community capability; "+
				"withholding it from any plan takes away a free feature", tier)
		}
	}

	// ⛔ DIRECTORY SYNC STAYS PAID. Community must not carry it; the trial and every paid plan must.
	if Has(TierCommunity, FeatIdpSync) {
		t.Error("⛔ COMMUNITY NOW CARRIES DIRECTORY SYNC. Only SSO sign-in moved to the free tier; " +
			"scheduled group and user sync is a paid capability")
	}
	for _, tier := range []Tier{TierTrial, TierStarter, TierGrowth, TierScale} {
		if !Has(tier, FeatIdpSync) {
			t.Errorf("⛔ %q lost directory sync. An evaluation must be able to test it, and paid plans "+
				"include it", tier)
		}
	}

	// ⛔ NOTHING ELSE MOVED INTO COMMUNITY. LIC-UX-1 moved exactly one feature.
	for _, f := range AllFeatures() {
		if f != FeatSSO && Has(TierCommunity, f) {
			t.Errorf("⛔ Community gained %q — only SSO sign-in was approved to move", f)
		}
	}

	// ⚠ MULTI-ORG IS DELIBERATELY NOT IN THE TRIAL, and this states why so nobody "completes the set".
	// Every finite ceiling multiplies by the number of organizations a deployment may create; the trial's
	// org ceiling of 1 is what keeps its 2-gateway band meaning 2. See the gateway-ceiling census.
	if Has(TierTrial, FeatMultiOrg) {
		t.Error("⛔ the trial gained multi_org — its gateway band is enforced per DEPLOYMENT precisely " +
			"because one org cannot be multiplied; granting multi-org to a free tier re-opens that")
	}
}
