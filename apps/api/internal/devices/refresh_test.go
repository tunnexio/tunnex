package devices

// CLI-ROUTES-1 (docs/CLI-ROUTES-1-decisions.md): a static device re-issues its mutable facts (never its
// key) and the issuance snapshot follows, so needs_reexport stops reporting a device that is current.

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
)

func auditCountTx(t *testing.T, tx pgx.Tx, org uuid.UUID, action string) int {
	t.Helper()
	var n int
	if err := tx.QueryRow(context.Background(), "SELECT count(*) FROM audit_logs WHERE org_id=$1 AND action=$2", org, action).Scan(&n); err != nil {
		t.Fatalf("count audit %s: %v", action, err)
	}
	return n
}

func staleNow(t *testing.T, svc *Service, org, dev uuid.UUID, current []string) bool {
	t.Helper()
	d, err := svc.q.GetDevice(context.Background(), sqlc.GetDeviceParams{ID: dev, OrgID: org})
	if err != nil {
		t.Fatalf("get device: %v", err)
	}
	return ProfileStale(d.ProvisioningMode, d.ProvisionedRanges, current, d.ProvisionedIp, d.AssignedIp,
		d.ProvisionedNodeID, d.NodeID, false)
}

func TestRefreshStaticConfigFollowsRangesAndClearsStale(t *testing.T) {
	ctx, tx := txOrSkip(t)
	svc, org, user, node := setup(t, tx, 10)
	ranges := []string{"10.160.0.0/24"}
	hasDNS := false
	svc.exportEnrich = func(context.Context, uuid.UUID) ([]string, bool, error) { return ranges, hasDNS, nil }

	res, err := svc.Create(ctx, CreateInput{OrgID: org, ActorID: user, OwnerID: user, NodeID: node, Name: "cli", Provisioning: "static", Platform: "linux"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	dev := res.Device.ID

	// The administrator approves a second range and a DNS forward after the device exists.
	ranges = []string{"10.160.0.0/24", "10.170.0.0/16"}
	hasDNS = true
	if !staleNow(t, svc, org, dev, ranges) {
		t.Fatal("before the refresh the device must be stale (a range was added)")
	}

	got, err := svc.RefreshStaticConfig(ctx, user, org, dev)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	c := got.Config
	for _, want := range []string{"10.99.0.0/24", "10.160.0.0/24", "10.170.0.0/16"} {
		if !slices.Contains(c.AllowedIPs, want) {
			t.Fatalf("AllowedIPs %v must carry %s (pool + current ranges)", c.AllowedIPs, want)
		}
	}
	if !slices.Equal(c.DNS, []string{"10.99.0.1"}) {
		t.Fatalf("DNS = %v, want the gateway's pool address when the org has DNS forwards", c.DNS)
	}
	if c.Endpoint != "gw.example.com:51820" || c.PeerPublicKey == "" || c.Address == "" || c.MTU == 0 || c.PersistentKeepalive == 0 {
		t.Fatalf("incomplete facts: %+v", c)
	}
	if c.Address != *res.Device.AssignedIp+"/32" {
		t.Fatalf("address %q must be the device's current allocation %q", c.Address, *res.Device.AssignedIp)
	}
	// The facts line up with what a fresh static create bakes (one rule set).
	if !strings.Contains(res.Config, "Endpoint = "+c.Endpoint) || !strings.Contains(res.Config, "PublicKey = "+c.PeerPublicKey) {
		t.Fatalf("refresh endpoint/key differ from the issued config:\n%s\n%+v", res.Config, c)
	}
	if staleNow(t, svc, org, dev, ranges) {
		t.Fatal("after the refresh the snapshot must match the current ranges (needs_reexport false)")
	}
	if n := auditCountTx(t, tx, org, "device.config_refreshed"); n != 1 {
		t.Fatalf("a refresh that changed the snapshot writes one audit event, got %d", n)
	}
	// Nothing changed since: no audit row per `tunnex up`.
	if _, err := svc.RefreshStaticConfig(ctx, user, org, dev); err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if n := auditCountTx(t, tx, org, "device.config_refreshed"); n != 1 {
		t.Fatalf("an unchanged refresh must not audit again, got %d events", n)
	}
}

func TestRefreshStaticConfigRefusals(t *testing.T) {
	ctx, tx := txOrSkip(t)
	svc, org, user, node := setup(t, tx, 10)
	svc.exportEnrich = func(context.Context, uuid.UUID) ([]string, bool, error) { return nil, false, nil }
	mk := func(name, provisioning, transport string) uuid.UUID {
		t.Helper()
		in := CreateInput{OrgID: org, ActorID: user, OwnerID: user, NodeID: node, Name: name, Provisioning: provisioning, Transport: transport}
		r, err := svc.Create(ctx, in)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return r.Device.ID
	}
	static := mk("static", "static", "")
	managed := mk("managed", "", "")
	ovpn := mk("ovpn", "", "openvpn")

	// Another member of the same organization: no oracle.
	other := uuid.New()
	if _, err := tx.Exec(ctx, "INSERT INTO users (id,email,name,status) VALUES ($1,$2,'O','active')", other, "o-"+other.String()+"@t"); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "INSERT INTO memberships (org_id,user_id,role) VALUES ($1,$2,'admin')", org, other); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		caller uuid.UUID
		dev    uuid.UUID
		want   string
	}{
		{"someone else's device", other, static, "device_not_found"},
		{"missing device", user, uuid.New(), "device_not_found"},
		{"managed device", user, managed, "device_not_refreshable"},
		{"openvpn device", user, ovpn, "device_not_refreshable"},
	}
	for _, tc := range cases {
		if _, err := svc.RefreshStaticConfig(ctx, tc.caller, org, tc.dev); code(err) != tc.want {
			t.Fatalf("%s: want %s, got %v", tc.name, tc.want, err)
		}
	}

	if _, err := tx.Exec(ctx, "UPDATE devices SET status='pending' WHERE id=$1", static); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RefreshStaticConfig(ctx, user, org, static); code(err) != "device_pending" {
		t.Fatalf("pending: want device_pending, got %v", err)
	}
	if _, err := tx.Exec(ctx, "UPDATE devices SET status='revoked', revoked_at=now() WHERE id=$1", static); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RefreshStaticConfig(ctx, user, org, static); code(err) != "device_revoked" {
		t.Fatalf("revoked: want device_revoked, got %v", err)
	}
}
