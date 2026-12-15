package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// BYODB-UX-1 D4, D6: 0264 lets every alert table hold the two database signals, recorded against the
// control plane's database. Up, down (rows the earlier schema cannot hold are removed, except deliveries
// already attempted, which are kept and ended) and up again.
func TestDatabaseAlertsMigrationPostgres(t *testing.T) {
	ctx, pool := testpostgres.NewAtVersion(t, 263)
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
	occurrence := func(key, dedup string) error {
		_, err := pool.Exec(context.Background(), `INSERT INTO alert_occurrences(org_id,event_key,dedup_key,resource_type,resource_id,severity,subject,state,first_observed_at,last_observed_at,occurrence_count)
			VALUES($1,$2,$3,'control_plane','database','warning','s','firing',now(),now(),1)`, org, key, dedup)
		return err
	}
	subscription := func(key string) error {
		_, err := pool.Exec(context.Background(), `INSERT INTO alert_subscriptions(org_id,destination_id,event_key) VALUES($1,$2,$3)`, org, destination, key)
		return err
	}
	keys := []string{"database.transaction_pooling", "database.unreachable"}
	if err := occurrence("database.unreachable", "before"); err == nil {
		t.Fatal("schema 263 accepted a database alert")
	}
	if err := occurrence("backup.failed", "backup"); err != nil {
		t.Fatal(err)
	}
	if err := subscription("backup.failed"); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(dsn, 264); err != nil {
		t.Fatalf("migrate to 0264: %v", err)
	}
	for _, key := range keys {
		if err := occurrence(key, "deployment:"+key); err != nil {
			t.Fatalf("%s occurrence after 0264: %v", key, err)
		}
		if err := subscription(key); err != nil {
			t.Fatalf("%s subscription after 0264: %v", key, err)
		}
	}
	for _, table := range []string{"alert_deliveries", "alert_delivery_cooldowns", "alert_occurrences", "alert_subscriptions"} {
		var check string
		if err := pool.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname=$1`, table+"_event_key_check").Scan(&check); err != nil {
			t.Fatal(err)
		}
		for _, key := range append([]string{"backup.restored"}, keys...) {
			if !strings.Contains(check, "'"+key+"'") {
				t.Fatalf("%s does not accept %s: %s", table, key, check)
			}
		}
	}
	var attempted, unattempted uuid.UUID
	for _, id := range []*uuid.UUID{&attempted, &unattempted} {
		if err := pool.QueryRow(ctx, `INSERT INTO alert_deliveries(org_id,destination_id,event_key,severity,dedup_key,payload)
			VALUES($1,$2,'database.unreachable','warning','deployment:database:unreachable','{}') RETURNING id`, org, destination).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO alert_delivery_attempts(org_id,delivery_id,attempt,outcome) VALUES($1,$2,1,'retryable_failure')`, org, attempted); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(dsn, 263); err != nil {
		t.Fatalf("migrate down to 0263 with an attempted database delivery: %v", err)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM alert_deliveries WHERE id=$1`, attempted).Scan(&state); err != nil || state != "failed" {
		t.Fatalf("attempted delivery after the way down: %q %v; want kept and ended", state, err)
	}
	var left, occurrences, subscriptions int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM alert_deliveries WHERE id=$1),
		(SELECT count(*) FROM alert_occurrences WHERE org_id=$2), (SELECT count(*) FROM alert_subscriptions WHERE org_id=$2)`, unattempted, org).Scan(&left, &occurrences, &subscriptions); err != nil {
		t.Fatal(err)
	}
	if left != 0 || occurrences != 1 || subscriptions != 1 {
		t.Fatalf("after the way down: delivery=%d occurrences=%d subscriptions=%d; want the backup rows only", left, occurrences, subscriptions)
	}
	if err := occurrence("database.transaction_pooling", "x"); err == nil {
		t.Fatal("schema 263 accepted a database alert after the way down")
	}
	if err := db.MigrateTo(dsn, 264); err != nil {
		t.Fatalf("migrate to 0264 again: %v", err)
	}
	if err := occurrence("database.transaction_pooling", "again"); err != nil {
		t.Fatal(err)
	}
}

// BYODB-UX-1: 0265 gives the installation a stable identity once; migrating again keeps it.
func TestInstallationIDMigrationPostgres(t *testing.T) {
	ctx, pool := testpostgres.NewAtVersion(t, 264)
	dsn := pool.Config().ConnString()
	if err := db.MigrateTo(dsn, 265); err != nil {
		t.Fatal(err)
	}
	var first string
	if err := pool.QueryRow(ctx, `SELECT value FROM system_settings WHERE key='installation_id'`).Scan(&first); err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(first); err != nil {
		t.Fatalf("installation id %q: %v", first, err)
	}
	if err := db.MigrateTo(dsn, 264); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO system_settings(key,value) VALUES('installation_id','kept')`); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(dsn, 265); err != nil {
		t.Fatal(err)
	}
	var kept string
	if err := pool.QueryRow(ctx, `SELECT value FROM system_settings WHERE key='installation_id'`).Scan(&kept); err != nil || kept != "kept" {
		t.Fatalf("an existing id was replaced: %q %v", kept, err)
	}
}
