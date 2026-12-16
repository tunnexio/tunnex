package sso

import (
	"testing"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/licence"
)

// ⭐ LIC-UX-1 — JIT ACCOUNTS AND DOMAIN AUTO-JOIN ARE COMMUNITY, AND SURVIVE ANY LICENCE STATE.
//
// Before LIC-UX-1 admission through SSO lapsed with a paid licence or a trial. SSO is now free, so a
// keyless deployment and a lapsed one both onboard new people on first sign-in. The seam still reads
// FeatSSO, so it is proven to refuse when the feature is withheld.
func TestSSOOnboardingIsCommunity(t *testing.T) {
	now := time.Now()
	for name, m := range map[string]*licence.Manager{
		"no licence":    {},
		"valid trial":   licence.NewTestManager("trial", now.Add(time.Hour)),
		"expired trial": licence.NewTestManager("trial", now.Add(-time.Hour)),
		"lapsed growth": licence.NewTestManager("growth", now.Add(-licence.GracePeriod-time.Hour)),
	} {
		if !(&Service{}).WithLicence(m).mayOnboard() {
			t.Errorf("⛔ %s: SSO refused to onboard a new person. SSO sign-in with JIT is Community since LIC-UX-1", name)
		}
	}
	if (&Service{}).WithLicence(licence.NewTestManagerWithout("", now.Add(time.Hour), licence.FeatSSO)).mayOnboard() {
		t.Error("⛔ mayOnboard passed without the SSO feature — the seam no longer reads FeatSSO")
	}
}
