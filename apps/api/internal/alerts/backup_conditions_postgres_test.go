package alerts

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// BKP-UX-3 D9 and D10 against the real schema: one organization receives the
// backup alerts (by default the oldest one a deployment administrator owns,
// never a customer organization the administrator created and owns later);
// alerts are recorded and resolved through the outbox; the restore is
// announced once and audited once; moving the receiving organization closes
// the old one's alerts with a neutral sentence.
func TestBackupAlertsOnTheRealSchema(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	org := func(name string, created string) uuid.UUID {
		id := uuid.New()
		exec(`INSERT INTO organizations(id,name,slug,created_at) VALUES($1,$2,$3,$4::timestamptz)`, id, name, name+"-"+id.String(), created)
		return id
	}
	user := func(cpAdmin bool) uuid.UUID {
		id := uuid.New()
		exec(`INSERT INTO users(id,email,name,cp_admin) VALUES($1,$2,'u',$3)`, id, id.String()+"@example.test", cpAdmin)
		return id
	}
	member := func(o, u uuid.UUID, role string) {
		exec(`INSERT INTO memberships(org_id,user_id,role) VALUES($1,$2,$3)`, o, u, role)
	}

	store := NewPostgresBackupAlertStore(pool)
	if _, ok, err := store.BackupAlertOrganization(ctx); err != nil || ok {
		t.Fatalf("no organization yet: ok=%v %v", ok, err)
	}
	// An older organization nobody with the capability owns is not the default.
	stray := org("stray", "2026-01-01T00:00:00Z")
	home := org("home", "2026-02-01T00:00:00Z")
	operator := user(true)
	member(home, operator, "owner")
	// The creator-owner path: after setup, only a deployment administrator
	// creates organizations, and becomes their owner. A customer's organization
	// made that way is not where backup alerts go.
	tenant := org("tenant", "2026-03-01T00:00:00Z")
	member(tenant, operator, "owner")
	customer := user(false)
	member(stray, customer, "owner")
	id, name, ok, err := BackupAlertOrganization(ctx, store.Queries)
	if err != nil || !ok || id != home || name != "home" {
		t.Fatalf("default = %v %q %v %v; want home", id, name, ok, err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	publisher := NewOutboxPublisher(NewPostgresOutbox(pool))
	failing := func() (hostupgrade.Backups, error) {
		return hostupgrade.Backups{State: hostupgrade.BackupStateFailed, ReasonCode: "database_unreachable", Timer: "on",
			UpdatedAt: now, LastSuccessAt: now.Add(-time.Hour), LastRestoreAt: now.Add(-time.Hour), LastRestoreDump: "tunnex-20261209T100000Z-manual.dump"}, nil
	}
	scanner := NewScopedProductConditionScanner(NewBackupHealthSource(failing, store), publisher, BackupConditionKeys())
	notifier := NewBackupRestoreNotifier(failing, store, publisher)
	for range 2 {
		if err := scanner.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if err := notifier.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	config := NewConfigService(pool, nil, nil)
	active, err := config.ListOccurrences(ctx, home, EventStateFiring)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[EventKey]Occurrence{}
	for _, o := range active {
		keys[o.EventKey] = o
	}
	if len(active) != 2 || keys[EventBackupFailed].ResourceType != "control_plane" || keys[EventBackupRestored].OccurrenceCount != 1 || keys[EventBackupFailed].Fields["what_to_do"] == "" {
		t.Fatalf("home active = %+v", active)
	}
	for _, other := range []uuid.UUID{tenant, stray} {
		if rows, err := config.ListOccurrences(ctx, other, ""); err != nil || len(rows) != 0 {
			t.Fatalf("organization %s got backup alerts: %+v %v", other, rows, err)
		}
	}
	var audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE action='backup.restored'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("restore audit rows = %d, %v", audits, err)
	}

	// Settings, Backups moves the alerts to tenant: home's alert is closed with
	// a neutral sentence, tenant gets it. The change is audited once.
	if _, err := store.SetBackupAlertOrganization(ctx, sqlc.SetBackupAlertOrganizationParams{Effective: home.String(), OrganizationID: tenant, ActorUserID: operator}); err != nil {
		t.Fatal(err)
	}
	if err := scanner.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	history, err := config.ListOccurrences(ctx, home, EventStateResolved)
	if err != nil || len(history) != 1 || history[0].Subject != "Resolved: No longer reported here: backup alerts now go to another organization." {
		t.Fatalf("home history = %+v %v", history, err)
	}
	if rows, err := config.ListOccurrences(ctx, tenant, EventStateFiring); err != nil || len(rows) != 1 || rows[0].EventKey != EventBackupFailed {
		t.Fatalf("tenant active = %+v %v", rows, err)
	}
	var meta string
	if err := pool.QueryRow(ctx, `SELECT metadata::text FROM audit_logs WHERE action='control_plane.backup_alert_org_updated'`).Scan(&meta); err != nil ||
		!strings.Contains(meta, `"organization_name": "tenant"`) || !strings.Contains(meta, `"previous_organization_name": "home"`) {
		t.Fatalf("audit = %s %v", meta, err)
	}
	// A deleted saved organization falls back to the default.
	exec(`UPDATE organizations SET deleted_at=now() WHERE id=$1`, tenant)
	if id, _, ok, err := BackupAlertOrganization(ctx, store.Queries); err != nil || !ok || id != home {
		t.Fatalf("after deleting the saved organization: %v %v %v", id, ok, err)
	}
	// The restore announcement ends silently when its day is over.
	publisher.now = func() time.Time { return now.Add(24 * time.Hour) }
	if ended, err := publisher.CloseExpiredOccurrences(ctx); err != nil || ended != 1 {
		t.Fatalf("ended = %d, %v", ended, err)
	}
}
