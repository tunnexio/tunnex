package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
)

type failingLifecycle struct {
	lifecycleRecorder
	failList, failPublish uuid.UUID
}

func (p *failingLifecycle) Publish(ctx context.Context, event Event) error {
	if event.OrgID == p.failPublish {
		return errors.New("publish failed")
	}
	return p.lifecycleRecorder.Publish(ctx, event)
}

func (p *failingLifecycle) ListFiringOccurrences(ctx context.Context, org uuid.UUID, keys []EventKey) ([]Event, error) {
	if org == p.failList {
		return nil, errors.New("list failed")
	}
	return nil, nil
}

// OBS-ALERT-1 D5: one organization's failure does not stop the scan for the others.
func TestScannerContinuesPastAFailingOrganization(t *testing.T) {
	t.Parallel()
	listFails, publishFails, healthy, unread := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	event := func(org uuid.UUID) Event {
		return Event{OrgID: org, Key: EventGatewayOffline, Severity: SeverityCritical, DedupKey: "gateway:g:offline", Subject: "Gateway g is not reporting",
			Resource: &ResourceRef{Type: "gateway", ID: "g"}}
	}
	source := productSource{
		snapshots: []ProductHealthSnapshot{{OrgID: listFails, Events: []Event{event(listFails)}}, {OrgID: publishFails, Events: []Event{event(publishFails)}}, {OrgID: healthy, Events: []Event{event(healthy)}}},
		// The source could not read a fourth organization and says so beside the snapshots it has.
		err: organizationFailure(unread, errors.New("source failed")),
	}
	publisher := &failingLifecycle{failList: listFails, failPublish: publishFails}
	err := NewProductConditionScanner(source, publisher).RunOnce(context.Background())
	if len(publisher.published) != 1 || publisher.published[0].OrgID != healthy {
		t.Fatalf("the healthy organization was not reconciled: %#v", publisher.published)
	}
	if err == nil {
		t.Fatal("failures were swallowed")
	}
	for _, org := range []uuid.UUID{listFails, publishFails, unread} {
		if !strings.Contains(err.Error(), org.String()) {
			t.Fatalf("the failure of %s is not reported: %v", org, err)
		}
	}
	if strings.Contains(err.Error(), healthy.String()) {
		t.Fatalf("the healthy organization is reported as failed: %v", err)
	}
}

func transportBody(t *testing.T, kind string, event Event) (string, map[string]any, map[string]string) {
	t.Helper()
	payload, err := json.Marshal(event.normalized())
	if err != nil {
		t.Fatal(err)
	}
	target, body, headers, err := transportRequest(kind, "secret", payload, "cp.example.com", "https://cp.example.com")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if err = json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return target, out, headers
}

// OBS-ALERT-1 D4: a resolved event closes the incident its trigger opened.
func TestResolvedEventClosesTheProviderIncident(t *testing.T) {
	t.Parallel()
	firing := Event{OrgID: uuid.New(), Key: EventGatewayOffline, Severity: SeverityCritical, DedupKey: "gateway:edge 1/a:offline", Subject: "Gateway edge is not reporting"}
	resolved := firing
	resolved.State, resolved.Subject = EventStateResolved, "Resolved: Gateway edge is not reporting"

	target, body, _ := transportBody(t, "pagerduty", firing)
	if target != "https://events.pagerduty.com/v2/enqueue" || body["event_action"] != "trigger" || body["dedup_key"] != firing.DedupKey {
		t.Fatalf("pagerduty trigger: %s %v", target, body)
	}
	target, body, _ = transportBody(t, "pagerduty", resolved)
	if target != "https://events.pagerduty.com/v2/enqueue" || body["event_action"] != "resolve" || body["dedup_key"] != firing.DedupKey || body["routing_key"] != "secret" {
		t.Fatalf("pagerduty resolve: %s %v", target, body)
	}
	if _, has := body["payload"]; has {
		t.Fatalf("a resolve carries a trigger payload: %v", body)
	}

	target, body, headers := transportBody(t, "opsgenie", firing)
	if target != "https://api.opsgenie.com/v2/alerts" || body["alias"] != firing.DedupKey || body["priority"] != "P1" {
		t.Fatalf("opsgenie create: %s %v", target, body)
	}
	target, body, headers = transportBody(t, "opsgenie", resolved)
	// The alias is a path segment: a space or a slash in it must not change the path.
	if target != "https://api.opsgenie.com/v2/alerts/gateway:edge%201%2Fa:offline/close?identifierType=alias" {
		t.Fatalf("opsgenie close address: %s", target)
	}
	if headers["Authorization"] != "GenieKey secret" || body["alias"] != nil || body["priority"] != nil || body["note"] == nil {
		t.Fatalf("opsgenie close: %v %v", headers, body)
	}

	// Every text destination says the condition ended instead of repeating its severity.
	_, slack, _ := transportBody(t, "slack", resolved)
	// ALERT-UX-2 D4: the headline names the state, never the signal key.
	if slack["text"] != "[Resolved] Gateway edge is not reporting" {
		t.Fatalf("resolved text: %v", slack["text"])
	}
	_, slack, _ = transportBody(t, "slack", firing)
	if slack["text"] != "[Critical] Gateway edge is not reporting" {
		t.Fatalf("firing text: %v", slack["text"])
	}
}

// OBS-ALERT-1 D2: a one-off signal is recorded with the time it stops being current, delivery on or off.
func TestOneOffSignalIsRecordedWithItsEndTime(t *testing.T) {
	t.Parallel()
	until := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	event := Event{OrgID: uuid.New(), Key: EventAIBudgetThreshold, Severity: SeverityWarning, DedupKey: "ai_budget:x", Subject: "User group eng reached 80% of its daily cost limit",
		Fields: map[string]string{"threshold_percent": "80"}, Resource: &ResourceRef{Type: "user_group", ID: uuid.NewString(), Name: "eng"}, ActiveUntil: &until}
	store := &outboxStore{org: sqlc.Organization{AlertingEnabled: false}}
	if err := NewOutboxPublisher(store).Publish(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if len(store.observed) != 1 || store.observed[0].Fields[activeUntilField] != "2026-11-30T00:00:00Z" || store.observed[0].Fields["threshold_percent"] != "80" {
		t.Fatalf("observed=%#v", store.observed)
	}
	if len(store.created) != 0 {
		t.Fatal("delivered with automatic delivery off")
	}
	if _, has := event.Fields[activeUntilField]; has {
		t.Fatal("the caller's fields were changed")
	}
	// An end time without a resource could never be listed, so it is refused.
	event.Resource = nil
	if err := event.Validate(); err == nil {
		t.Fatal("an end time without a resource was accepted")
	}
}

func TestNewResourceTypesAreKnown(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"ai_workload", "user_group", "agent_group", "agent"} {
		e := Event{OrgID: uuid.New(), Key: EventAIPriceUnknown, Severity: SeverityWarning, DedupKey: "k", Subject: "s", Resource: &ResourceRef{Type: kind, ID: "1"}}
		if err := e.Validate(); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

// OBS-ALERT-1 D2 and D6 against PostgreSQL: incidents are counted, a new incident restarts
// "first observed", and alerts end silently when dealt with or when their time passes.
func TestOccurrencePostgresIncidentsAndSilentEnd(t *testing.T) {
	dsn := os.Getenv("TUNNEX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("isolated PostgreSQL fixture required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err = pool.Exec(ctx, `CREATE TEMP TABLE alert_occurrences (
 org_id uuid,event_key text,dedup_key text,resource_type text,resource_id text,resource_name text,
 severity text,subject text,fields jsonb,state text,first_observed_at timestamptz,last_observed_at timestamptz,
 resolved_at timestamptz,occurrence_count bigint,UNIQUE(org_id,event_key,dedup_key))`); err != nil {
		t.Fatal(err)
	}
	store := &PostgresOutbox{pool: pool}
	org := uuid.New()
	start := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	read := func(dedup string) (state string, first, last time.Time, count int64) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT state,first_observed_at,last_observed_at,occurrence_count FROM alert_occurrences WHERE org_id=$1 AND dedup_key=$2`, org, dedup).Scan(&state, &first, &last, &count); err != nil {
			t.Fatal(err)
		}
		return
	}
	gateway := Event{OrgID: org, Key: EventGatewayOffline, DedupKey: "gateway:g:offline", Severity: SeverityCritical, Subject: "Gateway g is not reporting", State: EventStateFiring, Resource: &ResourceRef{Type: "gateway", ID: "g"}, Fields: map[string]string{}}
	observe := func(e Event, state EventState, at time.Time) {
		t.Helper()
		e.State = state
		if err := store.ObserveOccurrence(ctx, e, at); err != nil {
			t.Fatal(err)
		}
	}
	// Ten scans of one outage are one incident.
	for i := 0; i < 10; i++ {
		observe(gateway, EventStateFiring, start.Add(time.Duration(i)*time.Minute))
	}
	if state, first, _, count := read(gateway.DedupKey); state != "firing" || count != 1 || !first.Equal(start) {
		t.Fatalf("one outage: state=%s count=%d first=%s", state, count, first)
	}
	observe(gateway, EventStateResolved, start.Add(10*time.Minute))
	again := start.Add(time.Hour)
	observe(gateway, EventStateFiring, again)
	observe(gateway, EventStateFiring, again.Add(time.Minute))
	// The second outage is the second incident, and "first observed" is its start.
	if state, first, last, count := read(gateway.DedupKey); state != "firing" || count != 2 || !first.Equal(again) || !last.Equal(again.Add(time.Minute)) {
		t.Fatalf("second outage: state=%s count=%d first=%s last=%s", state, count, first, last)
	}

	oneOff := func(dedup, until string) Event {
		fields := map[string]string{}
		if until != "" {
			fields[activeUntilField] = until
		}
		return Event{OrgID: org, Key: EventAIBudgetThreshold, DedupKey: dedup, Severity: SeverityWarning, Subject: "limit", State: EventStateFiring, Resource: &ResourceRef{Type: "user_group", ID: "u"}, Fields: fields}
	}
	observe(oneOff("past", "2026-11-29T12:00:00Z"), EventStateFiring, start)
	observe(oneOff("future", "2026-11-30T00:00:00Z"), EventStateFiring, start)
	observe(oneOff("unreadable", "tomorrow"), EventStateFiring, start)
	observe(oneOff("handled", "2026-11-30T00:00:00Z"), EventStateFiring, start)

	now := time.Date(2026, 11, 29, 13, 0, 0, 0, time.UTC)
	ended, err := store.CloseExpiredOccurrences(ctx, now)
	if err != nil || ended != 1 {
		t.Fatalf("ended=%d err=%v", ended, err)
	}
	if state, _, last, _ := read("past"); state != "resolved" || !last.Equal(now) {
		t.Fatalf("past: %s %s", state, last)
	}
	// Not yet due, unreadable, and a condition with no end time all stay active.
	for _, dedup := range []string{"future", "unreadable", gateway.DedupKey} {
		if state, _, _, _ := read(dedup); state != "firing" {
			t.Fatalf("%s was ended", dedup)
		}
	}
	if err = store.CloseOccurrence(ctx, org, EventAIBudgetThreshold, "handled", now); err != nil {
		t.Fatal(err)
	}
	if state, _, _, _ := read("handled"); state != "resolved" {
		t.Fatal("a handled alert stayed active")
	}
	// Ending what is not there, or already ended, is not an error and touches nothing else.
	if err = store.CloseOccurrence(ctx, org, EventAIBudgetThreshold, "missing", now); err != nil {
		t.Fatal(err)
	}
	if err = store.CloseOccurrence(ctx, uuid.New(), EventAIBudgetThreshold, "future", now); err != nil {
		t.Fatal(err)
	}
	if state, _, _, _ := read("future"); state != "firing" {
		t.Fatal("another organization ended this alert")
	}
	var resolvedAt *time.Time
	if err = pool.QueryRow(ctx, `SELECT resolved_at FROM alert_occurrences WHERE org_id=$1 AND dedup_key='handled'`, org).Scan(&resolvedAt); err != nil || resolvedAt == nil || !resolvedAt.Equal(now) {
		t.Fatalf("resolved_at=%v err=%v", resolvedAt, err)
	}
}
