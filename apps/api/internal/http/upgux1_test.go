package http

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/release"
)

// UPG-UX-1 D1: the console knows what the host preflight will stop for, and names it.
func TestUPGUX1ReadinessNamesTheGatewaysThatBlock(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	node := func(org uuid.UUID, name string, policy int, reported, cert *time.Time, agent string, revoked bool) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := f.pool.QueryRow(f.ctx, `INSERT INTO nodes(org_id, name, status, cert_serial, capabilities, policy_reported_at, cert_not_after, agent_version, revoked_at)
			VALUES($1,$2,'active', gen_random_uuid()::text, jsonb_build_object('max_policy_version', $3::int), $4, $5, $6, CASE WHEN $7 THEN now() END) RETURNING id`,
			org, name, policy, reported, cert, agent, revoked).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	now := time.Now()
	at := func(d time.Duration) *time.Time { v := now.Add(d); return &v }
	node(f.orgA, "fine", 16, at(-time.Minute), at(40*time.Hour), "v9.9.9", false)
	expired := node(f.orgA, "expired", 16, at(-72*time.Hour), at(-24*time.Hour), "v9.9.9", false)
	node(f.orgB, "old", 3, at(-time.Minute), at(time.Hour), "v9.9.1", false)
	node(f.orgB, "quiet", 16, at(-5*time.Hour), at(time.Hour), "v9.9.9", false)
	node(f.orgA, "gone", 0, nil, at(-time.Hour), "", true)

	server := f.server
	server.releaseStatus = &release.Status{CurrentVersion: "v9.9.9", Verified: true}

	if _, err := server.GetHostUpgradeReadiness(f.as(t, f.ownerA), api.GetHostUpgradeReadinessRequestObject{}); err == nil {
		t.Fatal("an organization owner read deployment upgrade readiness")
	}
	operator := f.cpAdmin(t, f.ownerA)
	resp, err := server.GetHostUpgradeReadiness(f.as(t, operator), api.GetHostUpgradeReadinessRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	body := resp.(api.GetHostUpgradeReadiness200JSONResponse).Body
	if !body.Blocked || body.TotalGateways != 4 {
		t.Fatalf("blocked %v total %d", body.Blocked, body.TotalGateways)
	}
	got := map[string]api.HostUpgradeGatewayFinding{}
	for _, finding := range body.Findings {
		got[finding.GatewayName+"/"+string(finding.Kind)] = finding
	}
	for key, blocking := range map[string]bool{"expired/certificate_expired": true, "old/agent_too_old": true, "old/other_agent_version": false, "quiet/not_reporting": false} {
		finding, ok := got[key]
		if !ok || finding.Blocking != blocking {
			t.Fatalf("%s: listed %v blocking %v; findings %v", key, ok, finding.Blocking, keys(got))
		}
	}
	if len(got) != 4 {
		t.Fatalf("unexpected findings: %v", keys(got))
	}
	exp := got["expired/certificate_expired"]
	if exp.GatewayId != expired || exp.OrgId != f.orgA || exp.OrgName == "" || exp.CertificateExpiredAt == nil {
		t.Fatalf("the expired gateway is not identified: %+v", exp)
	}
	if body.Findings[0].Kind != api.CertificateExpired || !body.Findings[0].Blocking {
		t.Fatal("blocking findings do not come first")
	}
	if body.ControlPlaneVersion == nil || *body.ControlPlaneVersion != "v9.9.9" {
		t.Fatal("the control plane version is missing")
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// UPG-UX-1 D4: the catalog is read on request, not more often than the interval, and the answer
// says which of the three things happened.
func TestUPGUX1CheckForUpgrade(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	operator := f.cpAdmin(t, f.ownerA)
	ctx := f.as(t, operator)

	server := f.server
	if _, err := server.CheckForUpgrade(ctx, api.CheckForUpgradeRequestObject{}); err == nil {
		t.Fatal("an installation with update checks off answered a check")
	}

	clock := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	reads := 0
	var fail error
	status := &release.Status{CurrentVersion: "v9.9.9", Verified: true}
	server.releaseStatusProvider = func() *release.Status { return status }
	server.upgradeCheck = &upgradeCheckGate{now: func() time.Time { return clock }, refresh: func(context.Context) error { reads++; return fail }}

	if _, err := server.CheckForUpgrade(f.as(t, f.ownerA), api.CheckForUpgradeRequestObject{}); err == nil || reads != 0 {
		t.Fatal("an organization owner read the release catalog")
	}
	check := func() api.UpgradeCheckResult {
		t.Helper()
		resp, err := server.CheckForUpgrade(ctx, api.CheckForUpgradeRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		return resp.(api.CheckForUpgrade200JSONResponse).Body
	}
	if got := check(); got.Outcome != api.UpToDate || !got.Fresh || reads != 1 || got.CurrentVersion == nil {
		t.Fatalf("first check: %+v reads %d", got, reads)
	}
	clock = clock.Add(10 * time.Second)
	if got := check(); got.Fresh || reads != 1 {
		t.Fatalf("a second check inside the interval read the catalog again: %+v reads %d", got, reads)
	}
	clock = clock.Add(31 * time.Second)
	status = &release.Status{CurrentVersion: "v9.9.9", Verified: true, Available: true, Version: "v9.10.0"}
	if got := check(); got.Outcome != api.NewerRelease || got.Version == nil || *got.Version != "v9.10.0" || reads != 2 {
		t.Fatalf("newer release: %+v reads %d", got, reads)
	}
	clock = clock.Add(31 * time.Second)
	fail = errors.New("catalog down")
	if got := check(); got.Outcome != api.Unreachable || reads != 3 {
		t.Fatalf("unreachable catalog: %+v", got)
	}
}
