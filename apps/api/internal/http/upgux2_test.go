package http

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/release"
)

// UPG-UX-2 D1, D2: a gateway whose certificate expired and that renews it by itself is named and
// does not stop the upgrade; one with no key on record still does.
func TestUPGUX2ReadinessTellsRenewableFromNot(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	now := time.Now()
	node := func(name string, cert time.Time, key *string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := f.pool.QueryRow(f.ctx, `INSERT INTO nodes(org_id, name, status, cert_serial, capabilities, policy_reported_at, cert_not_after, agent_version, cert_public_key)
			VALUES($1,$2,'active', gen_random_uuid()::text, jsonb_build_object('max_policy_version', 16), $3, $4, 'v9.9.9', $5) RETURNING id`,
			f.orgA, name, now.Add(-72*time.Hour), cert, key).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	key := "cmVjb3JkZWQta2V5"
	away := node("switched-off", now.Add(-24*time.Hour), &key)

	server := f.server
	server.releaseStatus = &release.Status{CurrentVersion: "v9.9.9", Verified: true}
	operator := f.cpAdmin(t, f.ownerA)
	read := func() api.HostUpgradeReadiness {
		t.Helper()
		resp, err := server.GetHostUpgradeReadiness(f.as(t, operator), api.GetHostUpgradeReadinessRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		return resp.(api.GetHostUpgradeReadiness200JSONResponse).Body
	}

	body := read()
	if body.Blocked || len(body.Findings) != 1 {
		t.Fatalf("blocked %v findings %+v", body.Blocked, body.Findings)
	}
	got := body.Findings[0]
	if got.Kind != api.CertificateExpiredRenewable || got.Blocking || got.GatewayId != away || got.CertificateExpiredAt == nil {
		t.Fatalf("the gateway that renews by itself: %+v", got)
	}

	keyless := node("enrolled-long-ago", now.Add(-24*time.Hour), nil)
	body = read()
	if !body.Blocked || len(body.Findings) != 2 {
		t.Fatalf("blocked %v findings %+v", body.Blocked, body.Findings)
	}
	first := body.Findings[0]
	if first.Kind != api.CertificateExpired || !first.Blocking || first.GatewayId != keyless {
		t.Fatalf("the gateway that cannot renew is not first and blocking: %+v", first)
	}
	if body.Findings[1].Kind != api.CertificateExpiredRenewable || body.Findings[1].Blocking {
		t.Fatalf("second finding: %+v", body.Findings[1])
	}
}
