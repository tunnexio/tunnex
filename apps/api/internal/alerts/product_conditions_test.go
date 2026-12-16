package alerts

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/nodes"
)

type productSource struct {
	snapshots []ProductHealthSnapshot
	err       error
}

func (s productSource) Snapshots(context.Context) ([]ProductHealthSnapshot, error) {
	return s.snapshots, s.err
}

type lifecycleRecorder struct {
	active     []Event
	published  []Event
	listedKeys []EventKey
}

func (p *lifecycleRecorder) Publish(_ context.Context, event Event) error {
	p.published = append(p.published, event.normalized())
	return event.Validate()
}

func (p *lifecycleRecorder) ListFiringOccurrences(_ context.Context, _ uuid.UUID, keys []EventKey) ([]Event, error) {
	p.listedKeys = append([]EventKey(nil), keys...)
	return append([]Event(nil), p.active...), nil
}

func TestProductScannerPublishesRecoveryAndCurrentConditions(t *testing.T) {
	t.Parallel()
	orgID := uuid.New()
	current := Event{OrgID: orgID, Key: EventGatewayOffline, Severity: SeverityCritical, DedupKey: "gateway:new:offline", Subject: "Gateway new is not reporting"}
	previous := Event{OrgID: orgID, Key: EventSiteLinkDown, Severity: SeverityCritical, DedupKey: "site:old:link-down", Subject: "Site old has no healthy gateway path"}
	publisher := &lifecycleRecorder{active: []Event{previous}}
	scanner := NewProductConditionScanner(productSource{snapshots: []ProductHealthSnapshot{{OrgID: orgID, Events: []Event{current}}}}, publisher)
	if err := scanner.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(publisher.published) != 2 {
		t.Fatalf("published=%#v", publisher.published)
	}
	if publisher.published[0].State != EventStateResolved || publisher.published[0].Fields["resolution"] == "" {
		t.Fatalf("first event=%#v, want explicit resolution", publisher.published[0])
	}
	if publisher.published[1].State != EventStateFiring || publisher.published[1].DedupKey != current.DedupKey {
		t.Fatalf("second event=%#v, want current firing condition", publisher.published[1])
	}
}

func TestProductScannerDoesNotInferRecoveryFromSourceFailure(t *testing.T) {
	t.Parallel()
	publisher := &lifecycleRecorder{active: []Event{{OrgID: uuid.New(), Key: EventGatewayOffline, Severity: SeverityCritical, DedupKey: "x", Subject: "x"}}}
	err := NewProductConditionScanner(productSource{err: errors.New("evidence unavailable")}, publisher).RunOnce(context.Background())
	if err == nil || len(publisher.published) != 0 {
		t.Fatalf("err=%v published=%#v", err, publisher.published)
	}
}

func TestProductScannerReconcilesOnlyItsEvidenceDomain(t *testing.T) {
	t.Parallel()
	orgID := uuid.New()
	publisher := &lifecycleRecorder{}
	scanner := NewScopedProductConditionScanner(productSource{snapshots: []ProductHealthSnapshot{{OrgID: orgID}}}, publisher, deviceKeys)
	if err := scanner.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(publisher.listedKeys) != 1 || publisher.listedKeys[0] != EventDevicePostureBlocked {
		t.Fatalf("listed keys=%v, want device domain only", publisher.listedKeys)
	}
}

func TestGatewaySiteEventsAreResourceScopedAndSiteDeduplicated(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 29, 10, 0, 0, 0, time.UTC)
	orgID, siteID := uuid.New(), uuid.New()
	first, second := uuid.New(), uuid.New()
	rows := []sqlc.Node{
		{ID: first, OrgID: orgID, Name: "gw-one", Status: "active", SiteID: pgtype.UUID{Bytes: siteID, Valid: true}, LastSeenAt: pgtype.Timestamptz{Time: now, Valid: true}},
		{ID: second, OrgID: orgID, Name: "gw-two", Status: "active", SiteID: pgtype.UUID{Bytes: siteID, Valid: true}, LastSeenAt: pgtype.Timestamptz{Time: now, Valid: true}},
	}
	health := map[uuid.UUID]nodes.PolicyHealth{
		first:  {Degraded: true, Kind: nodes.KindSiteLinkDown},
		second: {Degraded: true, Kind: nodes.KindSiteLinkDown},
	}
	events := gatewaySiteEvents(orgID, rows, map[uuid.UUID]string{siteID: "prod"}, health, now)
	if len(events) != 1 || events[0].Key != EventSiteLinkDown || events[0].Resource == nil || events[0].Resource.ID != siteID.String() {
		t.Fatalf("events=%#v, want one site-scoped condition", events)
	}
}

func TestGatewaySiteEventsPreferOfflineOverStalePolicy(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	orgID, gatewayID := uuid.New(), uuid.New()
	row := sqlc.Node{ID: gatewayID, OrgID: orgID, Name: "edge", Status: "active", LastSeenAt: pgtype.Timestamptz{Time: now.Add(-2 * nodes.ReportFreshnessWindow), Valid: true}}
	events := gatewaySiteEvents(orgID, []sqlc.Node{row}, nil, map[uuid.UUID]nodes.PolicyHealth{gatewayID: {Degraded: true, Kind: nodes.KindSilentDesync}}, now)
	if len(events) != 1 || events[0].Key != EventGatewayOffline {
		t.Fatalf("events=%#v, want only gateway offline", events)
	}
}

func TestDeviceEventsUseCanonicalPostureBlock(t *testing.T) {
	t.Parallel()
	orgID := uuid.New()
	blockedID, pendingID := uuid.New(), uuid.New()
	state := "noncompliant"
	events := deviceEvents(orgID, []sqlc.ListDevicesByOrgRow{
		{Device: sqlc.Device{ID: blockedID, OrgID: orgID, Name: "laptop", Status: "active", HealthBlocked: true}, EvaluatedState: &state},
		{Device: sqlc.Device{ID: pendingID, OrgID: orgID, Name: "pending", Status: "pending", HealthBlocked: true}},
	})
	if len(events) != 1 || events[0].Key != EventDevicePostureBlocked || events[0].Resource == nil || events[0].Resource.ID != blockedID.String() {
		t.Fatalf("events=%#v, want one active posture-blocked device", events)
	}
	if events[0].Fields["evaluated_state"] != state {
		t.Fatalf("fields=%#v, want canonical evaluated state", events[0].Fields)
	}
}

func TestKubernetesEventsBindConnectorInventoryAndServiceImpact(t *testing.T) {
	t.Parallel()
	orgID, clusterID, connectorID, poolID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	now := time.Date(2026, 8, 29, 10, 0, 0, 0, time.UTC)
	clusters := []sqlc.ListK8sClusterConnectorViewsForOrgRow{{
		ID: clusterID, OrgID: orgID, Name: "payments",
		ConnectorPoolID:       pgtype.UUID{Bytes: poolID, Valid: true},
		ActiveConnectorNodeID: pgtype.UUID{Bytes: connectorID, Valid: true},
	}}
	services := []sqlc.ListActiveK8sServicesForOrgRow{{
		ID: uuid.New(), ClusterID: clusterID, Name: "api",
		ConnectorPoolID: pgtype.UUID{Bytes: poolID, Valid: true}, PoolConnectorEligible: false,
	}}
	health := map[uuid.UUID]nodes.PolicyHealth{connectorID: {Degraded: true, Kind: nodes.KindK8sEndpointsUnavailable}}
	events := kubernetesEvents(orgID, clusters, services, health, map[uuid.UUID]time.Time{clusterID: now.Add(-time.Minute)}, now)
	want := map[EventKey]bool{
		EventKubernetesConnectorDegraded:  false,
		EventKubernetesInventoryStale:     false,
		EventKubernetesServiceUnavailable: false,
	}
	for _, event := range events {
		if _, ok := want[event.Key]; ok {
			want[event.Key] = true
		}
		if event.Resource == nil || event.Resource.Type != "kubernetes_cluster" || event.Resource.ID != clusterID.String() {
			t.Fatalf("event=%#v, want cluster provenance", event)
		}
	}
	for key, seen := range want {
		if !seen {
			t.Fatalf("events=%#v, missing %s", events, key)
		}
	}
}

func TestKubernetesEventsDoNotCallFreshInventoryStale(t *testing.T) {
	t.Parallel()
	orgID, clusterID, connectorID := uuid.New(), uuid.New(), uuid.New()
	now := time.Now().UTC()
	clusters := []sqlc.ListK8sClusterConnectorViewsForOrgRow{{ID: clusterID, OrgID: orgID, Name: "healthy", ConnectorNodeID: pgtype.UUID{Bytes: connectorID, Valid: true}}}
	events := kubernetesEvents(orgID, clusters, nil, map[uuid.UUID]nodes.PolicyHealth{connectorID: {Kind: nodes.KindHealthy}}, map[uuid.UUID]time.Time{clusterID: now.Add(time.Minute)}, now)
	if len(events) != 0 {
		t.Fatalf("events=%#v, want no false condition", events)
	}
}

// SMOKE-FIX-1 F12: with gw-b stopped, Network A (gw-a healthy) must never read as down. The org-wide link
// verdict marks both gateways site_link_down; only B has no gateway online.
func TestGatewaySiteEventsNeverReportAHealthySiteAsDown(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 16, 15, 45, 0, 0, time.UTC)
	orgID, siteA, siteB := uuid.New(), uuid.New(), uuid.New()
	gwA, gwB := uuid.New(), uuid.New()
	rows := []sqlc.Node{
		{ID: gwA, OrgID: orgID, Name: "gw-a", Status: "active", SiteID: pgtype.UUID{Bytes: siteA, Valid: true}, LastSeenAt: pgtype.Timestamptz{Time: now, Valid: true}},
		{ID: gwB, OrgID: orgID, Name: "gw-b", Status: "active", SiteID: pgtype.UUID{Bytes: siteB, Valid: true}, LastSeenAt: pgtype.Timestamptz{Time: now.Add(-2 * nodes.ReportFreshnessWindow), Valid: true}},
	}
	health := map[uuid.UUID]nodes.PolicyHealth{
		gwA: {Degraded: true, Kind: nodes.KindSiteLinkDown},
		gwB: {Degraded: true, Kind: nodes.KindSiteLinkDown},
	}
	events := gatewaySiteEvents(orgID, rows, map[uuid.UUID]string{siteA: "Network A", siteB: "Network B"}, health, now)
	bySubject := map[string]Event{}
	for _, event := range events {
		bySubject[event.Subject] = event
		if strings.Contains(event.Subject, "Network A has no") {
			t.Fatalf("healthy Network A reported as down: %q", event.Subject)
		}
	}
	if e, ok := bySubject["Gateway gw-b is not reporting"]; !ok || e.Severity != SeverityCritical {
		t.Fatalf("missing gw-b offline: %#v", events)
	}
	if e, ok := bySubject["Site Network B has no gateway online"]; !ok || e.Severity != SeverityCritical || e.DedupKey != "site:"+siteB.String()+":link-down" {
		t.Fatalf("missing Network B down: %#v", events)
	}
	e, ok := bySubject["Site Network A cannot reach Network B: no gateway is online there"]
	if !ok || e.Severity != SeverityWarning || e.Key != EventSiteLinkDown || e.DedupKey != "site:"+siteA.String()+":remote-link-down" || e.Fields["unreachable_sites"] != "Network B" {
		t.Fatalf("missing Network A link consequence: %#v", events)
	}
	if len(events) != 3 {
		t.Fatalf("events = %d, want 3: %#v", len(events), events)
	}
}

// ALERT-UX-2 D6 (live on v0.1.67): the link verdict arrived while gw-b was still inside its offline window,
// so no site was known to be down and healthy Network A was raised as CRITICAL. A site whose own gateway
// reports is a consequence: always a warning, named once the silent site is known.
func TestSiteLinkBeforeTheSilentGatewayIsOfflineIsAWarning(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 16, 15, 45, 0, 0, time.UTC)
	orgID, siteA, siteB := uuid.New(), uuid.New(), uuid.New()
	gwA, gwB := uuid.New(), uuid.New()
	rows := []sqlc.Node{
		{ID: gwA, OrgID: orgID, Name: "gw-a", Status: "active", SiteID: pgtype.UUID{Bytes: siteA, Valid: true}, LastSeenAt: pgtype.Timestamptz{Time: now, Valid: true}},
		// Silent for 45 s: the handshake stall is already seen, the 60 s offline window not yet crossed.
		{ID: gwB, OrgID: orgID, Name: "gw-b", Status: "active", SiteID: pgtype.UUID{Bytes: siteB, Valid: true}, LastSeenAt: pgtype.Timestamptz{Time: now.Add(-45 * time.Second), Valid: true}},
	}
	health := map[uuid.UUID]nodes.PolicyHealth{
		gwA: {Degraded: true, Kind: nodes.KindSiteLinkDown},
		gwB: {Degraded: true, Kind: nodes.KindSiteLinkDown},
	}
	events := gatewaySiteEvents(orgID, rows, map[uuid.UUID]string{siteA: "Network A", siteB: "Network B"}, health, now)
	if len(events) != 2 {
		t.Fatalf("events = %#v", events)
	}
	for _, e := range events {
		if e.Key != EventSiteLinkDown || e.Severity != SeverityWarning || e.Subject == "" {
			t.Fatalf("a site whose own gateway reports was raised as %s: %q", e.Severity, e.Subject)
		}
		if _, named := e.Fields["unreachable_sites"]; named {
			t.Fatalf("no site is known to be down yet: %#v", e.Fields)
		}
	}
}
