package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// BKP-UX-3 D10: 0262 lets every alert table hold the five backup signals and the alert centre record
// them against the control plane's backups. Up, down (the rows the earlier schema cannot hold are
// removed, except deliveries already attempted, which are append-only history and are kept and ended)
// and up again.
func TestBackupAlertsMigrationPostgres(t *testing.T) {
	ctx, pool := testpostgres.NewAtVersion(t, 261)
	dsn := pool.Config().ConnString()
	org, user := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'alerts',$2)`, org, "alerts-"+org.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,email,name) VALUES($1,$2,'u')`, user, user.String()+"@example.test"); err != nil {
		t.Fatal(err)
	}
	var destination uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO alert_destinations(org_id,kind,name,endpoint_sealed,endpoint_fingerprint,endpoint_host,created_by_user_id)
		VALUES($1,'webhook','hook','\x00','0123456789ab','hooks.example.test',$2) RETURNING id`, org, user).Scan(&destination); err != nil {
		t.Fatal(err)
	}
	occurrence := func(key, dedup, resourceType string) error {
		_, err := pool.Exec(context.Background(), `INSERT INTO alert_occurrences(org_id,event_key,dedup_key,resource_type,resource_id,severity,subject,state,first_observed_at,last_observed_at,occurrence_count)
			VALUES($1,$2,$3,$4,CASE WHEN $4='' THEN '' ELSE 'backups' END,'warning','s','firing',now(),now(),1)`, org, key, dedup, resourceType)
		return err
	}
	subscription := func(key string) error {
		_, err := pool.Exec(context.Background(), `INSERT INTO alert_subscriptions(org_id,destination_id,event_key) VALUES($1,$2,$3)`, org, destination, key)
		return err
	}
	keys := []string{"backup.failed", "backup.overdue", "backup.schedule_not_running", "backup.restore_test_failed", "backup.restored"}
	if err := occurrence("backup.failed", "before", "control_plane"); err == nil {
		t.Fatal("schema 261 accepted a backup alert")
	}
	if err := subscription("backup.overdue"); err == nil {
		t.Fatal("schema 261 accepted a backup subscription")
	}
	if err := occurrence("gateway.offline", "gateway", "gateway"); err != nil {
		t.Fatal(err)
	}
	if err := subscription("gateway.offline"); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(dsn, 262); err != nil {
		t.Fatalf("migrate to 0262: %v", err)
	}
	for _, key := range keys {
		if err := occurrence(key, "deployment:"+key, "control_plane"); err != nil {
			t.Fatalf("%s occurrence after 0262: %v", key, err)
		}
		if err := subscription(key); err != nil {
			t.Fatalf("%s subscription after 0262: %v", key, err)
		}
	}
	for _, table := range []string{"alert_deliveries", "alert_delivery_cooldowns"} {
		var check string
		if err := pool.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname=$1`, table+"_event_key_check").Scan(&check); err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			if !strings.Contains(check, "'"+key+"'") {
				t.Fatalf("%s does not accept %s: %s", table, key, check)
			}
		}
	}
	if err := occurrence("backup.spaceship", "x", "control_plane"); err == nil {
		t.Fatal("an unknown backup key was accepted")
	}
	// Two backup deliveries: one attempted (its attempt row is append-only and RESTRICTs the delivery),
	// one never attempted.
	var attempted, unattempted uuid.UUID
	for _, id := range []*uuid.UUID{&attempted, &unattempted} {
		if err := pool.QueryRow(ctx, `INSERT INTO alert_deliveries(org_id,destination_id,event_key,severity,dedup_key,payload)
			VALUES($1,$2,'backup.failed','warning','deployment:backup:failed','{}') RETURNING id`, org, destination).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO alert_delivery_attempts(org_id,delivery_id,attempt,outcome) VALUES($1,$2,1,'retryable_failure')`, org, attempted); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(dsn, 261); err != nil {
		t.Fatalf("migrate down to 0261 with an attempted backup delivery: %v", err)
	}
	var state string
	var failed bool
	if err := pool.QueryRow(ctx, `SELECT state, failed_at IS NOT NULL FROM alert_deliveries WHERE id=$1`, attempted).Scan(&state, &failed); err != nil || state != "failed" || !failed {
		t.Fatalf("attempted delivery after the way down: %q %v %v; want kept and ended", state, failed, err)
	}
	var left int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM alert_deliveries WHERE id=$1`, unattempted).Scan(&left); err != nil || left != 0 {
		t.Fatalf("unattempted backup delivery kept: %d %v", left, err)
	}
	var validated bool
	if err := pool.QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conname='alert_deliveries_event_key_check'`).Scan(&validated); err != nil || validated {
		t.Fatalf("delivery constraint validated=%v %v; want NOT VALID", validated, err)
	}
	// The restored constraint still refuses a new backup delivery.
	if _, err := pool.Exec(ctx, `INSERT INTO alert_deliveries(org_id,destination_id,event_key,severity,dedup_key,payload)
		VALUES($1,$2,'backup.failed','warning','x','{}')`, org, destination); err == nil {
		t.Fatal("schema 261 accepted a new backup delivery")
	}
	var occurrences, subscriptions int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM alert_occurrences WHERE org_id=$1), (SELECT count(*) FROM alert_subscriptions WHERE org_id=$1)`, org).Scan(&occurrences, &subscriptions); err != nil {
		t.Fatal(err)
	}
	if occurrences != 1 || subscriptions != 1 {
		t.Fatalf("after the way down: %d occurrences, %d subscriptions; want the gateway rows only", occurrences, subscriptions)
	}
	if err := db.MigrateTo(dsn, 262); err != nil {
		t.Fatalf("migrate to 0262 again: %v", err)
	}
	if err := occurrence("backup.restored", "again", "control_plane"); err != nil {
		t.Fatal(err)
	}
}
