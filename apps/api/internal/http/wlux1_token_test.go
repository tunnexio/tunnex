package http

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
)

// WL-UX-1 D7: a rate limit is retried by the CLI, so it must not read as a refusal.
func TestWorkloadTokenFailureMapping(t *testing.T) {
	for _, tc := range []struct {
		err        error
		status     int
		code       string
		retryAfter int
	}{
		{&apierr.Error{Status: 429, Code: "rate_limited", RetryAfter: 7}, 429, "slow_down", 7},
		{&apierr.Error{Status: 403, Code: "forbidden"}, 401, "invalid_client", 0},
		{&apierr.Error{Status: 401, Code: "unauthenticated"}, 401, "invalid_client", 0},
		{&apierr.Error{Status: 503, Code: "ai_gateway_unavailable"}, 503, "temporarily_unavailable", 0},
		{errors.New("database down"), 503, "temporarily_unavailable", 0},
	} {
		status, code, retry := workloadTokenFailure(tc.err)
		if status != tc.status || code != tc.code || retry != tc.retryAfter {
			t.Errorf("%v -> %d %s %d", tc.err, status, code, retry)
		}
	}
}

// WL-UX-1 D6: workload and enrollment-key events name their target, and only
// within the organization being read.
func TestWLUX1AuditNamesWorkloadTargets(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	workload := func(org uuid.UUID, name string) (uuid.UUID, uuid.UUID) {
		t.Helper()
		w, k := uuid.New(), uuid.New()
		if _, err := f.pool.Exec(f.ctx, `INSERT INTO ai_workloads(id, org_id, name) VALUES($1,$2,$3)`, w, org, name); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(f.ctx, `INSERT INTO ai_workload_enrollment_keys(id, org_id, workload_id, secret_hash, name, reusable, max_uses, expires_at) VALUES($1,$2,$3,$4,$5,false,1,now()+interval '1 day')`,
			k, org, w, append(k[:], w[:]...), name+" key"); err != nil {
			t.Fatal(err)
		}
		return w, k
	}
	mineW, mineK := workload(f.orgA, "production/support-bot")
	theirsW, _ := workload(f.orgB, "other/tenant-bot")
	for _, row := range [][3]string{
		{"t.workload", "ai_workload", mineW.String()},
		{"t.key", "ai_workload_enrollment_key", mineK.String()},
		{"t.other_workload", "ai_workload", theirsW.String()},
	} {
		if _, err := f.pool.Exec(f.ctx, `INSERT INTO audit_logs(org_id, actor_user_id, action, target_type, target_id) VALUES($1,$2,$3,$4,$5)`, f.orgA, f.ownerA.ID, row[0], row[1], row[2]); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := f.server.ListAuditLogs(f.as(t, f.ownerA), api.ListAuditLogsRequestObject{OrgId: f.orgA})
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]*string{}
	for _, e := range resp.(api.ListAuditLogs200JSONResponse).Body {
		names[e.Action] = e.TargetName
	}
	if n := names["t.workload"]; n == nil || *n != "production/support-bot" {
		t.Fatalf("workload name %v", n)
	}
	if n := names["t.key"]; n == nil || *n != "production/support-bot key" {
		t.Fatalf("enrollment key name %v", n)
	}
	if n, listed := names["t.other_workload"]; !listed || n != nil {
		t.Fatalf("another organization's workload was named: %v", n)
	}
}
