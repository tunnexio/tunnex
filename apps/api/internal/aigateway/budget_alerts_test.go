package aigateway

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/tunnexio/tunnex/apps/api/internal/alerts"
)

// AI-READY-1: 50/80/100% alerts of a daily limit, once per subject,
// threshold and UTC day; only the highest newly crossed one is sent.
func TestBudgetAlertsOncePerThresholdPerDay(t *testing.T) {
	ctx, f := newPriceFixture(t)
	publisher := &recordingPublisher{}
	f.policies.SetAlertPublisher(publisher)
	f.engine.unpriced = false
	budgetPage = budgetCursor{}
	f.exec(`UPDATE organizations SET ai_gateway_enabled=true WHERE id=$1`, f.org)

	pass := func() BudgetAlertResult {
		t.Helper()
		r, err := f.policies.EvaluateBudgetAlerts(ctx, 500)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	severities := func() []alerts.Severity {
		publisher.mu.Lock()
		defer publisher.mu.Unlock()
		out := []alerts.Severity{}
		for _, e := range publisher.events {
			if e.Key == alerts.EventAIBudgetThreshold {
				out = append(out, e.Severity)
			}
		}
		return out
	}

	// Limit 5 USD. Under half: nothing.
	f.engine.usage = 2
	if r := pass(); r.Subjects != 1 || r.Published != 0 {
		t.Fatalf("under 50%%: %+v", r)
	}
	// 50%: one info alert; a second pass at the same spend sends nothing.
	f.engine.usage = 2.5
	pass()
	pass()
	if got := severities(); len(got) != 1 || got[0] != alerts.SeverityInfo {
		t.Fatalf("50%%: %v", got)
	}
	// A jump past 80% and 100% at once sends only the critical alert.
	f.engine.usage = 7
	pass()
	pass()
	got := severities()
	if len(got) != 2 || got[1] != alerts.SeverityCritical {
		t.Fatalf("jump to 100%%: %v", got)
	}
	publisher.mu.Lock()
	last := publisher.events[len(publisher.events)-1]
	publisher.mu.Unlock()
	if last.Fields["subject_kind"] != "user_group" || last.Fields["subject_name"] != "Engineering" || last.Fields["threshold_percent"] != "100" || last.Fields["limit_usd"] != "5.00" || last.Fields["spend_usd"] != "7.00" {
		t.Fatalf("alert fields: %+v", last.Fields)
	}
	// OBS-ALERT-1 D2: the alert names its subject and lasts until the UTC day ends, and reaching 100%
	// ends the 50% and 80% alerts of the same subject and day in the alert centre.
	if last.Resource == nil || last.Resource.Type != "user_group" || last.Resource.Name != "Engineering" || last.Resource.ID != last.Fields["subject_id"] {
		t.Fatalf("alert resource: %+v", last.Resource)
	}
	if last.ActiveUntil == nil || last.ActiveUntil.Format("2006-01-02T15:04:05Z") <= last.Fields["day"]+"T23:59:59Z" || last.ActiveUntil.UTC().Hour() != 0 {
		t.Fatalf("alert end: %v for day %s", last.ActiveUntil, last.Fields["day"])
	}
	publisher.mu.Lock()
	closed := append([]string(nil), publisher.closed...)
	publisher.mu.Unlock()
	prefix := "ai.budget_threshold ai_budget:user_group:" + last.Fields["subject_id"] + ":" + last.Fields["day"] + ":"
	if len(closed) != 2 || closed[0] != prefix+"80" || closed[1] != prefix+"50" {
		t.Fatalf("lower thresholds ended: %v", closed)
	}
	var marks int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM ai_gateway_alert_marks WHERE org_id=$1 AND mark_key LIKE 'budget:user_group:%'`, f.org).Scan(&marks); err != nil || marks != 3 {
		t.Fatalf("want three marks for today, got %d %v", marks, err)
	}

	// A failed usage read marks nothing and is retried next pass.
	f.exec(`DELETE FROM ai_gateway_alert_marks WHERE org_id=$1`, f.org)
	failed := errors.New("private usage failure")
	f.engine.usageFor = func([]string) (float64, error) { return 0, failed }
	if r := pass(); r.Skipped != 1 || r.Published != 0 {
		t.Fatalf("failed read: %+v", r)
	}
	f.engine.usageFor = nil
	if r := pass(); r.Published != 1 {
		t.Fatalf("retry after a failed read: %+v", r)
	}

	// A failed send keeps no mark, so the next pass sends it.
	f.exec(`DELETE FROM ai_gateway_alert_marks WHERE org_id=$1`, f.org)
	f.policies.SetAlertPublisher(failingPublisher{})
	if r := pass(); r.Published != 0 || r.Skipped != 1 {
		t.Fatalf("failed send: %+v", r)
	}
	f.policies.SetAlertPublisher(publisher)
	if r := pass(); r.Published != 1 {
		t.Fatalf("resend after a failed send: %+v", r)
	}

	// An organization with the gateway off is not evaluated.
	f.exec(`UPDATE organizations SET ai_gateway_enabled=false WHERE id=$1`, f.org)
	if r := pass(); r.Subjects != 0 {
		t.Fatalf("gateway off: %+v", r)
	}
}

type failingPublisher struct{}

func (failingPublisher) Publish(context.Context, alerts.Event) error {
	return errors.New("outbox down")
}

// A workload's daily limit counts its static keys' usage too, and a static key
// with its own daily limit is its own subject (AI-KEYS-1 + AI-READY-1).
func TestBudgetAlertsCoverWorkloadsAndStaticKeys(t *testing.T) {
	ctx, f := newPriceFixture(t)
	publisher := &recordingPublisher{}
	f.policies.SetAlertPublisher(publisher)
	f.engine.unpriced = false
	budgetPage = budgetCursor{}
	f.exec(`UPDATE organizations SET ai_gateway_enabled=true WHERE id=$1`, f.org)
	f.exec(`DELETE FROM ai_user_group_cost_limits WHERE org_id=$1`, f.org)
	workload, key := uuid.New(), uuid.New()
	f.exec(`INSERT INTO ai_workloads(id,org_id,name,daily_usd_threshold,native_key_id) VALUES($1,$2,'billing-api',10,'workload-native')`, workload, f.org)
	f.exec(`INSERT INTO ai_workload_static_keys(id,org_id,workload_id,name,secret_hash,hint,scope,workload_epoch,expires_at,created_by,native_key_id,daily_usd_threshold)
 VALUES($1,$2,$3,'ci-key',$4,'abcd','internal',1,now()+interval '10 days',$5,'key-native',2)`, key, f.org, workload, make([]byte, 32), f.owner)
	seen := map[string][]string{}
	f.engine.usageFor = func(ids []string) (float64, error) {
		if len(ids) == 1 && ids[0] == "key-native" {
			seen["key"] = ids
			return 1.5, nil // 75% of the key's 2 USD
		}
		seen["workload"] = ids
		return 9, nil // 90% of the workload's 10 USD
	}
	r, err := f.policies.EvaluateBudgetAlerts(ctx, 500)
	if err != nil || r.Subjects != 2 || r.Published != 2 {
		t.Fatalf("pass: %+v %v", r, err)
	}
	if got := seen["workload"]; len(got) != 2 || got[0] != "key-native" || got[1] != "workload-native" {
		t.Fatalf("workload usage ids: %v", got)
	}
	kinds := map[string]string{}
	publisher.mu.Lock()
	for _, e := range publisher.events {
		kinds[e.Fields["subject_kind"]] = e.Fields["threshold_percent"]
	}
	publisher.mu.Unlock()
	if kinds["workload"] != "80" || kinds["workload_key"] != "50" {
		t.Fatalf("alerts: %v", kinds)
	}
}
