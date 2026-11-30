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

// UPG-UX-2 D1, D2: an expired certificate stops an upgrade only when the gateway cannot renew it.
func TestUPGUX2ExpiredCertificateBlocksOnlyWithoutARecordedKey(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	away := Gateway{Name: "switched-off", MaxPolicyVersion: 16, ReportedAt: at(-72 * time.Hour), CertNotAfter: at(-24 * time.Hour), AgentVersion: "v0.1.55", HasRecordedKey: true}
	keyless := Gateway{Name: "enrolled-long-ago", MaxPolicyVersion: 16, ReportedAt: at(-72 * time.Hour), CertNotAfter: at(-24 * time.Hour), AgentVersion: "v0.1.55"}
	valid := Gateway{Name: "fine", MaxPolicyVersion: 16, ReportedAt: at(-time.Minute), CertNotAfter: at(time.Hour), AgentVersion: "v0.1.55", HasRecordedKey: true}

	fleet := Classify([]Gateway{away, valid}, now, 16, 2, "v0.1.55")
	if fleet.Blocked() || names(fleet.CertExpiredRenewable) != "switched-off " || len(fleet.CertExpired) != 0 {
		t.Fatalf("a gateway that renews by itself blocked the upgrade: %+v", fleet)
	}
	if names(fleet.Stale) != "switched-off " {
		t.Fatalf("stale = %q", names(fleet.Stale))
	}
	fleet = Classify([]Gateway{away, keyless, valid}, now, 16, 2, "v0.1.55")
	if !fleet.Blocked() || names(fleet.CertExpired) != "enrolled-long-ago " || names(fleet.CertExpiredRenewable) != "switched-off " {
		t.Fatalf("a gateway that cannot renew did not block: %+v", fleet)
	}
	// An unrecorded expiry is unknown, never expired, with or without a key.
	unknown := Classify([]Gateway{{Name: "u", MaxPolicyVersion: 16, ReportedAt: at(-time.Minute)}}, now, 16, 2, "v0.1.55")
	if len(unknown.CertExpired)+len(unknown.CertExpiredRenewable) != 0 {
		t.Fatal("an unrecorded expiry was read as expired")
	}
}
