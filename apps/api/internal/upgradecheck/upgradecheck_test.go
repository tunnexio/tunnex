package upgradecheck

import (
	"testing"
	"time"
)

func names(gs []Gateway) string {
	out := ""
	for _, g := range gs {
		out += g.Name + " "
	}
	return out
}

func TestClassifySortsTheFleet(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	fleet := Classify([]Gateway{
		{Name: "fine", MaxPolicyVersion: 16, ReportedAt: at(-time.Minute), CertNotAfter: at(40 * time.Hour), AgentVersion: "v0.1.55"},
		{Name: "expired", MaxPolicyVersion: 16, ReportedAt: at(-72 * time.Hour), CertNotAfter: at(-24 * time.Hour), AgentVersion: "v0.1.55"},
		{Name: "old", MaxPolicyVersion: 14, ReportedAt: at(-time.Minute), CertNotAfter: at(time.Hour), AgentVersion: "v0.1.40"},
		{Name: "silent", MaxPolicyVersion: 0, CertNotAfter: at(time.Hour)},
		{Name: "quiet", MaxPolicyVersion: 15, ReportedAt: at(-5 * time.Hour), CertNotAfter: at(time.Hour), AgentVersion: "v0.1.47"},
		{Name: "devbuild", MaxPolicyVersion: 16, ReportedAt: at(-time.Minute), CertNotAfter: at(time.Hour), AgentVersion: "sha-1234567"},
	}, now, 16, 2, "v0.1.55")

	if fleet.Total != 6 || fleet.OldestAllowed != 15 {
		t.Fatalf("total %d oldest %d", fleet.Total, fleet.OldestAllowed)
	}
	for list, want := range map[string]string{
		names(fleet.CertExpired):   "expired ",
		names(fleet.TooOld):        "old ",
		names(fleet.NeverReported): "silent ",
		names(fleet.Stale):         "expired silent quiet ",
		names(fleet.OtherAgent):    "old quiet ",
	} {
		if list != want {
			t.Fatalf("got %q, want %q", list, want)
		}
	}
	if !fleet.Blocked() {
		t.Fatal("a fleet with an expired certificate does not block")
	}
}

func TestClassifyDoesNotBlockOnWhatIsOnlyWorthSaying(t *testing.T) {
	now := time.Now()
	old := now.Add(-3 * time.Hour)
	fleet := Classify([]Gateway{{Name: "quiet", MaxPolicyVersion: 16, ReportedAt: &old, AgentVersion: "v0.1.1"}}, now, 16, 2, "v0.1.55")
	if fleet.Blocked() || len(fleet.Stale) != 1 || len(fleet.OtherAgent) != 1 {
		t.Fatalf("%+v", fleet)
	}
	if Classify(nil, now, 16, 2, "v0.1.55").Blocked() {
		t.Fatal("an empty fleet blocks")
	}
	// A control plane built from source has no release version to compare with.
	if got := Classify([]Gateway{{Name: "g", MaxPolicyVersion: 16, ReportedAt: &now, AgentVersion: "v0.1.1"}}, now, 16, 2, "dev"); len(got.OtherAgent) != 0 {
		t.Fatal("compared agent versions against a build that is not a release")
	}
}
