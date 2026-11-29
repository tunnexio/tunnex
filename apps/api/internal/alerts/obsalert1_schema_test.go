package alerts

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

// OBS-ALERT-1 against the real schema: an AI Gateway signal is recorded with delivery off, listed as
// active, and leaves the active list when its time passes; the agent condition reads run as written.
func TestOneOffSignalLifecycleOnTheRealSchema(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	org := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'alerts',$2)`, org, "alerts-"+org.String()); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err := pool.QueryRow(ctx, `SELECT alerting_enabled FROM organizations WHERE id=$1`, org).Scan(&enabled); err != nil || enabled {
		t.Fatalf("automatic delivery is expected off by default: %v %v", enabled, err)
	}
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	publisher := NewOutboxPublisher(NewPostgresOutbox(pool))
	publisher.now = func() time.Time { return now }
	until := EndOfUTCDay(now)
	for _, e := range []Event{
		{OrgID: org, Key: EventAIBudgetThreshold, Severity: SeverityWarning, DedupKey: "ai_budget:user_group:g:2026-11-29:80", Subject: "User group Engineering reached 80% of its daily cost limit",
			Fields: map[string]string{"threshold_percent": "80"}, Resource: AISubjectResource("user_group", "g", "Engineering"), ActiveUntil: &until},
		{OrgID: org, Key: EventAIPriceUnknown, Severity: SeverityWarning, DedupKey: "ai_price_unknown:agent_group:a:m:2026-11-29", Subject: "Model without a price used under a daily limit: m",
			Resource: AISubjectResource("agent_group", "a", "support-agents"), ActiveUntil: &until},
		{OrgID: org, Key: EventAIWorkloadStaticKeyExpiring, Severity: SeverityCritical, DedupKey: "ai_workload_static_key:k", Subject: "Static API key expires in 3 days",
			Resource: AISubjectResource("workload_key", "w", "support-bot"), ActiveUntil: &until},
		DriftEvent(org, uuid.New(), "", "apply_failed", 4),
	} {
		if err := publisher.Publish(ctx, e); err != nil {
			t.Fatalf("%s: %v", e.Key, err)
		}
	}
	config := NewConfigService(pool, nil, nil)
	active, err := config.ListOccurrences(ctx, org, EventStateFiring)
	if err != nil || len(active) != 4 {
		t.Fatalf("active=%d err=%v", len(active), err)
	}
	var deliveries int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM alert_deliveries WHERE org_id=$1`, org).Scan(&deliveries); err != nil || deliveries != 0 {
		t.Fatalf("deliveries with automatic delivery off: %d %v", deliveries, err)
	}
	// Before the day ends nothing is closed; after it, the three day-bound alerts leave Active and the
	// drift alert, a condition with no end time, stays.
	if ended, err := publisher.CloseExpiredOccurrences(ctx); err != nil || ended != 0 {
		t.Fatalf("ended early: %d %v", ended, err)
	}
	now = until
	if ended, err := publisher.CloseExpiredOccurrences(ctx); err != nil || ended != 3 {
		t.Fatalf("ended=%d err=%v", ended, err)
	}
	active, err = config.ListOccurrences(ctx, org, EventStateFiring)
	if err != nil || len(active) != 1 || active[0].EventKey != EventAgentConfigurationDrift {
		t.Fatalf("still active: %+v err=%v", active, err)
	}
	history, err := config.ListOccurrences(ctx, org, EventStateResolved)
	if err != nil || len(history) != 3 {
		t.Fatalf("history=%d err=%v", len(history), err)
	}
	// The agent condition reads, drift included, are valid against this schema.
	snapshots, err := NewAgentProductHealthSource(NewPostgresConditionStore(pool), func(context.Context) ([]uuid.UUID, error) { return []uuid.UUID{org}, nil }).Snapshots(ctx)
	if err != nil || len(snapshots) != 1 || len(snapshots[0].Events) != 0 {
		t.Fatalf("agent snapshot: %+v %v", snapshots, err)
	}
}
