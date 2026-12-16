package nodes

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/licence"
)

// ⛔ LIC-UX-1 — AN EXPIRED OR LAPSED LICENCE ENROLS GATEWAYS LIKE COMMUNITY, NEVER WORSE.
//
// Until LIC-UX-1 an expired key refused every new gateway and agent node outright (`licence_expired`), so
// a deployment whose trial ended could enrol nothing, while a keyless Community install could enrol one.
// The ceiling check is now the only gate, and it reads the ENROLMENT tier: the licensed tier while the key
// is valid, Community once it is expired or lapsed. licence's own tests prove the tier; this proves the
// enrolment path asks for it.
func TestEnrolmentFollowsCommunityAfterExpiry(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name string
		svc  *Service
		want licence.Tier
	}{
		{"no manager", &Service{}, licence.TierCommunity},
		{"valid growth", &Service{licence: licence.NewTestManager("growth", now.Add(time.Hour))}, licence.TierGrowth},
		{"expired growth", &Service{licence: licence.NewTestManager("growth", now.Add(-time.Hour))}, licence.TierCommunity},
		{"lapsed growth", &Service{licence: licence.NewTestManager("growth", now.Add(-licence.GracePeriod-time.Hour))}, licence.TierCommunity},
		{"expired trial", &Service{licence: licence.NewTestManager("trial", now.Add(-time.Hour))}, licence.TierCommunity},
	} {
		if got := tc.svc.effectiveTier(now); got != tc.want {
			t.Errorf("%s: enrolment tier = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// ⛔ THE OLD BLANKET REFUSAL IS GONE FROM EVERY ENROLMENT PATH. A second gate beside the ceiling would make
// an expired licence worse than Community again, and the paths that mint join tokens are three files apart.
func TestNoBlanketExpiryRefusalOnEnrolment(t *testing.T) {
	for _, file := range []string{"service.go", "lifecycle_claim.go"} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{`"licence_expired"`, "checkNewPrincipalAllowed()", "AllowsNewPrincipals("} {
			for i, line := range strings.Split(string(src), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") {
					continue
				}
				if strings.Contains(line, banned) {
					t.Errorf("⛔ %s:%d still has %s — an expired licence would refuse what Community allows", file, i+1, banned)
				}
			}
		}
	}
}

// ⭐ THE EXPIRED REFUSAL SAYS WHAT STILL WORKS, THE NEW LIMIT, THE COUNT, AND THAT THE TOKEN SURVIVES.
func TestExpiredCeilingRefusalIsLegible(t *testing.T) {
	s := &Service{licence: licence.NewTestManager("growth", time.Now().Add(-time.Hour))}
	msg := s.expiredCeilingRefusal(time.Now(), 1)
	for _, want := range []string{
		"keeps working", "New devices and AI agents can still be added",
		"free Community limit of 1 gateway", "1 is already enrolled", "still valid", "Renew",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the expired refusal never says %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "growth") {
		t.Errorf("the expired refusal names the expired band, whose ceiling no longer applies:\n%s", msg)
	}
	if many := s.expiredCeilingRefusal(time.Now(), 20); !strings.Contains(many, "20 are already enrolled") {
		t.Errorf("plural count reads wrong:\n%s", many)
	}
}

// ⛔ THE REFUSAL SAYS THE TOKEN SURVIVES — AND IT DOES NOW, WHICH IS THE POINT.
//
// This test used to assert the OPPOSITE ("used up — mint a new one"), because the ceiling check ran after
// ConsumeJoinToken and every refusal destroyed the operator's token. That was registered as a known
// asymmetry and then bit twice in one session, so the ordering was fixed rather than documented: peek,
// validate, consume. A refusal the operator can fix must not destroy what they need to retry.
func TestBandRefusalSaysTheTokenSurvives(t *testing.T) {
	msg := (&Service{}).ceilingRefusal(licence.TierTrial, 2, 2)
	for _, want := range []string{"still valid", "keep working", "upgrade the licence"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the band refusal never says %q:\n%s", want, msg)
		}
	}
	// ⛔ AND IT MUST NOT TELL THEM TO MINT A NEW ONE. That instruction was correct while the token burned
	// and is now actively wrong — it would send an operator to replace something that still works.
	if strings.Contains(msg, "used up") || strings.Contains(msg, "mint a new") {
		t.Error("the refusal still claims the token is spent — it is not, since the ceiling check now " +
			"runs BEFORE ConsumeJoinToken")
	}
	// ⚠ The count pluralises separately from the ceiling.
	if one := (&Service{}).ceilingRefusal(licence.TierCommunity, 1, 1); !strings.Contains(one, "1 is already enrolled") {
		t.Errorf("singular count reads wrong:\n%s", one)
	}
}
