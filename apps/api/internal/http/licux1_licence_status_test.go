package http

import (
	"testing"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/licence"
)

// ⛔ LIC-UX-1 — THE CEILING THE CONSOLE SHOWS IS THE CEILING THE SERVER ENFORCES, EXPIRED OR NOT.
//
// During grace the tier is still the paid one (features keep working), but enrolment already follows
// Community. Serving the paid tier's ceiling would show "20" to an expired Growth deployment that the very
// next enrolment refuses at 1.
func TestLicenceStatusServesTheEnrolmentCeiling(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name    string
		m       *licence.Manager
		tier    licence.Tier
		ceiling int
	}{
		{"valid growth", licence.NewTestManager("growth", now.Add(time.Hour)), licence.TierGrowth, 20},
		{"expired growth (grace)", licence.NewTestManager("growth", now.Add(-time.Hour)), licence.TierGrowth, 1},
		{"lapsed growth", licence.NewTestManager("growth", now.Add(-licence.GracePeriod-time.Hour)), licence.TierCommunity, 1},
		{"no licence", &licence.Manager{}, licence.TierCommunity, 1},
	} {
		body := licenceStatusBody(tc.m.Evaluate(now), tc.m.EnrolmentTier(now), licence.StoreHealth{})
		if string(body.Tier) != string(tc.tier) {
			t.Errorf("%s: tier = %s, want %s — features must not change during grace", tc.name, body.Tier, tc.tier)
		}
		if body.GatewayCeiling == nil || *body.GatewayCeiling != tc.ceiling {
			t.Errorf("%s: gateway_ceiling = %v, want %d", tc.name, body.GatewayCeiling, tc.ceiling)
		}
		// Organizations follow the same enrolment tier: Growth is unlimited (absent), Community is 1.
		if wantOrg := tc.ceiling == 1; wantOrg != (body.OrgCeiling != nil && *body.OrgCeiling == 1) {
			t.Errorf("%s: org_ceiling = %v, want 1 only when enrolment is Community", tc.name, body.OrgCeiling)
		}
		sso := false
		for _, f := range body.Features {
			if f == string(licence.FeatSSO) {
				sso = true
			}
		}
		if !sso {
			t.Errorf("%s: features %v lack sso — the console shows SSO from this list", tc.name, body.Features)
		}
	}
}
