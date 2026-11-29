package db_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// OBS-ALERT-1: 0260 lets the alert centre record AI Gateway signals with the workload, user group or
// agent group they are about. Up, down and up again, with rows of both kinds present.
func TestAlertOccurrenceAIResourcesMigrationPostgres(t *testing.T) {
	ctx, pool := testpostgres.NewAtVersion(t, 259)
	dsn := pool.Config().ConnString()
	org := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'alerts',$2)`, org, "alerts-"+org.String()); err != nil {
		t.Fatal(err)
	}
	insert := func(dedup, resourceType string) error {
		_, err := pool.Exec(context.Background(), `INSERT INTO alert_occurrences(org_id,event_key,dedup_key,resource_type,resource_id,severity,subject,state,first_observed_at,last_observed_at,occurrence_count)
			VALUES($1,'ai.budget_threshold',$2,$3,'r','warning','limit','firing',now(),now(),1)`, org, dedup, resourceType)
		return err
	}
	if err := insert("before", "user_group"); err == nil {
		t.Fatal("schema 259 accepted a user_group alert")
	}
	if err := insert("gateway", "gateway"); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(dsn, 260); err != nil {
		t.Fatalf("migrate to 0260: %v", err)
	}
	for _, kind := range []string{"ai_workload", "user_group", "agent_group"} {
		if err := insert(kind, kind); err != nil {
			t.Fatalf("%s after 0260: %v", kind, err)
		}
	}
	if err := insert("unknown", "spaceship"); err == nil {
		t.Fatal("an unknown resource type was accepted")
	}
	if err := db.MigrateTo(dsn, 259); err != nil {
		t.Fatalf("migrate down to 0259: %v", err)
	}
	var kept int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM alert_occurrences WHERE org_id=$1`, org).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("after the way down: %d rows, %v; want the gateway row only", kept, err)
	}
	if err := db.MigrateTo(dsn, 260); err != nil {
		t.Fatalf("migrate to 0260 again: %v", err)
	}
	if err := insert("again", "ai_workload"); err != nil {
		t.Fatal(err)
	}
}
