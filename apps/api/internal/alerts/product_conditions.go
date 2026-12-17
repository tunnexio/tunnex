package alerts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/nodes"
)

var (
	gatewaySiteKeys = []EventKey{EventGatewayOffline, EventGatewayPolicyDegraded, EventSiteLinkDown}
	deviceKeys      = []EventKey{EventDevicePostureBlocked}
	kubernetesKeys  = []EventKey{EventKubernetesConnectorDegraded, EventKubernetesInventoryStale, EventKubernetesServiceUnavailable}
)

type ProductHealthSnapshot struct {
	OrgID  uuid.UUID
	Events []Event
	// RetainDedupKeys prevents missing/unknown evidence from resolving existing incidents.
	RetainDedupKeys []string
	// ResolvedSubjects, by dedup key, is the sentence a condition that is no
	// longer observed is resolved with. Without one, "Resolved: <subject>".
	ResolvedSubjects map[string]string
}

type ProductHealthSource interface {
	Snapshots(context.Context) ([]ProductHealthSnapshot, error)
}

type LifecyclePublisher interface {
	Publisher
	ListFiringOccurrences(context.Context, uuid.UUID, []EventKey) ([]Event, error)
}

// ProductConditionScanner reconciles a complete per-organization snapshot.
// A source failure aborts the scan before any recovery is inferred: missing
// evidence must never be presented as a resolved incident.
type ProductConditionScanner struct {
	source    ProductHealthSource
	publisher LifecyclePublisher
	keys      []EventKey
}

func NewProductConditionScanner(source ProductHealthSource, publisher LifecyclePublisher) *ProductConditionScanner {
	return NewScopedProductConditionScanner(source, publisher, gatewaySiteKeys)
}

func GatewaySiteKeys() []EventKey { return append([]EventKey(nil), gatewaySiteKeys...) }
func DeviceKeys() []EventKey      { return append([]EventKey(nil), deviceKeys...) }
func KubernetesKeys() []EventKey  { return append([]EventKey(nil), kubernetesKeys...) }

// NewScopedProductConditionScanner keeps recovery inference inside one evidence
// domain. A Kubernetes read failure must not resolve gateway conditions (or the
// reverse), so each complete snapshot is reconciled only against its own keys.
func NewScopedProductConditionScanner(source ProductHealthSource, publisher LifecyclePublisher, keys []EventKey) *ProductConditionScanner {
	return &ProductConditionScanner{source: source, publisher: publisher, keys: append([]EventKey(nil), keys...)}
}

// RunOnce reconciles every organization it has a snapshot for. A source may
// return snapshots together with an error naming the organizations it could
// not read: those have no snapshot, so nothing is inferred for them, and the
// rest are still reconciled. A failure while reconciling one organization does
// not stop the next (OBS-ALERT-1 D5). Every failure is reported at the end.
func (s *ProductConditionScanner) RunOnce(ctx context.Context) error {
	if s == nil || s.source == nil || s.publisher == nil {
		return fmt.Errorf("product alert scanner is not configured")
	}
	snapshots, sourceErr := s.source.Snapshots(ctx)
	failures := []error{sourceErr}
	for _, snapshot := range snapshots {
		if err := s.reconcile(ctx, snapshot); err != nil {
			failures = append(failures, organizationFailure(snapshot.OrgID, err))
		}
	}
	return errors.Join(failures...)
}

func organizationFailure(orgID uuid.UUID, err error) error {
	return fmt.Errorf("organization %s: %w", orgID, err)
}

// reconcile resolves what is no longer observed and publishes what is. Its
// first failure ends this organization's pass: a half-read list of active
// alerts must not be treated as the whole list.
func (s *ProductConditionScanner) reconcile(ctx context.Context, snapshot ProductHealthSnapshot) error {
	current := make(map[string]struct{}, len(snapshot.Events))
	for _, event := range snapshot.Events {
		current[string(event.Key)+"\x1f"+event.DedupKey] = struct{}{}
	}
	active, err := s.publisher.ListFiringOccurrences(ctx, snapshot.OrgID, s.keys)
	if err != nil {
		return err
	}
	retained := make(map[string]bool, len(snapshot.RetainDedupKeys))
	for _, key := range snapshot.RetainDedupKeys {
		retained[key] = true
	}
	for _, previous := range active {
		if retained[previous.DedupKey] {
			continue
		}
		if _, ok := current[string(previous.Key)+"\x1f"+previous.DedupKey]; ok {
			continue
		}
		previous.State = EventStateResolved
		previous.Subject = resolvedSubject(previous.Subject)
		if previous.Fields == nil {
			previous.Fields = map[string]string{}
		}
		// The source may say why the condition is no longer reported: a
		// proven recovery, or only that it no longer applies (BKP-UX-3 D10).
		if sentence := strings.TrimSpace(snapshot.ResolvedSubjects[previous.DedupKey]); sentence != "" {
			previous.Subject = resolvedSubject(sentence)
		}
		previous.Fields["resolution"] = "condition no longer observed"
		if err := s.publisher.Publish(ctx, previous); err != nil {
			return err
		}
	}
	for _, event := range snapshot.Events {
		if err := s.publisher.Publish(ctx, event); err != nil {
			return err
		}
	}
	return nil
}

type DeviceProductHealthSource struct{ q *sqlc.Queries }

func NewDeviceProductHealthSource(pool *pgxpool.Pool) *DeviceProductHealthSource {
	return &DeviceProductHealthSource{q: sqlc.New(pool)}
}

func (s *DeviceProductHealthSource) Snapshots(ctx context.Context) ([]ProductHealthSnapshot, error) {
	if s == nil || s.q == nil {
		return nil, fmt.Errorf("device alert source is not configured")
	}
	orgs, err := s.q.ListOrganizations(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ProductHealthSnapshot, 0, len(orgs))
	var failures []error
	for _, org := range orgs {
		rows, err := s.q.ListDevicesByOrg(ctx, org.ID)
		if err != nil {
			failures = append(failures, organizationFailure(org.ID, err))
			continue
		}
		out = append(out, ProductHealthSnapshot{OrgID: org.ID, Events: deviceEvents(org.ID, rows)})
	}
	return out, errors.Join(failures...)
}

func deviceEvents(orgID uuid.UUID, rows []sqlc.ListDevicesByOrgRow) []Event {
	events := make([]Event, 0)
	for _, row := range rows {
		device := row.Device
		// Pending and revoked devices do not currently carry traffic. Alert only
		// when the canonical enforcement bit excludes an otherwise-active device.
		if device.Status != "active" || !device.HealthBlocked {
			continue
		}
		events = append(events, Event{
			OrgID: orgID, Key: EventDevicePostureBlocked, Severity: SeverityCritical,
			DedupKey: "device:" + device.ID.String() + ":posture-blocked",
			Subject:  "Device " + device.Name + " is blocked by posture policy",
			Fields: map[string]string{
				"device_id": device.ID.String(), "device_name": device.Name,
				"evaluated_state": stringValue(row.EvaluatedState, "blocked"),
			},
			Resource: &ResourceRef{Type: "device", ID: device.ID.String(), Name: device.Name},
		})
	}
	return events
}

func stringValue(value *string, fallback string) string {
	if value == nil || strings.TrimSpace(*value) == "" {
		return fallback
	}
	return *value
}

type KubernetesProductHealthSource struct {
	pool  *pgxpool.Pool
	q     *sqlc.Queries
	nodes *nodes.Service
	now   func() time.Time
}

func NewKubernetesProductHealthSource(pool *pgxpool.Pool, nodeService *nodes.Service) *KubernetesProductHealthSource {
	return &KubernetesProductHealthSource{pool: pool, q: sqlc.New(pool), nodes: nodeService, now: time.Now}
}

type inventoryFreshness struct {
	clusterID  uuid.UUID
	freshUntil time.Time
}

func (s *KubernetesProductHealthSource) Snapshots(ctx context.Context) ([]ProductHealthSnapshot, error) {
	if s == nil || s.pool == nil || s.q == nil || s.nodes == nil {
		return nil, fmt.Errorf("Kubernetes alert source is not configured")
	}
	orgs, err := s.q.ListOrganizations(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ProductHealthSnapshot, 0, len(orgs))
	var failures []error
	for _, org := range orgs {
		snapshot, err := s.snapshot(ctx, org.ID)
		if err != nil {
			failures = append(failures, organizationFailure(org.ID, err))
			continue
		}
		out = append(out, snapshot)
	}
	return out, errors.Join(failures...)
}

func (s *KubernetesProductHealthSource) snapshot(ctx context.Context, orgID uuid.UUID) (ProductHealthSnapshot, error) {
	clusters, err := s.q.ListK8sClusterConnectorViewsForOrg(ctx, orgID)
	if err != nil {
		return ProductHealthSnapshot{}, err
	}
	services, err := s.q.ListActiveK8sServicesForOrg(ctx, orgID)
	if err != nil {
		return ProductHealthSnapshot{}, err
	}
	nodeRows, err := s.nodes.ListNodes(ctx, orgID)
	if err != nil {
		return ProductHealthSnapshot{}, err
	}
	nodeHealth := s.nodes.PolicyHealthForNodes(ctx, orgID, nodeRows)
	freshness, err := s.inventoryFreshness(ctx, orgID)
	if err != nil {
		return ProductHealthSnapshot{}, err
	}
	return ProductHealthSnapshot{OrgID: orgID, Events: kubernetesEvents(orgID, clusters, services, nodeHealth, freshness, s.now().UTC())}, nil
}

func (s *KubernetesProductHealthSource) inventoryFreshness(ctx context.Context, orgID uuid.UUID) (map[uuid.UUID]time.Time, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (cluster_id) cluster_id, fresh_until
		FROM k8s_service_inventory_reports
		WHERE org_id=$1
		ORDER BY cluster_id, replay_sequence DESC, received_at DESC, id DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]time.Time{}
	for rows.Next() {
		var row inventoryFreshness
		if err := rows.Scan(&row.clusterID, &row.freshUntil); err != nil {
			return nil, err
		}
		out[row.clusterID] = row.freshUntil
	}
	return out, rows.Err()
}

func kubernetesEvents(orgID uuid.UUID, clusters []sqlc.ListK8sClusterConnectorViewsForOrgRow, services []sqlc.ListActiveK8sServicesForOrgRow, health map[uuid.UUID]nodes.PolicyHealth, freshness map[uuid.UUID]time.Time, now time.Time) []Event {
	events := make([]Event, 0)
	clusterNames := make(map[uuid.UUID]string, len(clusters))
	connectorUnavailable := make(map[uuid.UUID]string, len(clusters))
	for _, cluster := range clusters {
		clusterNames[cluster.ID] = cluster.Name
		connectorID, configured := selectedClusterConnector(cluster)
		reason := ""
		if !configured {
			reason = "no selected connector"
		} else if h, ok := health[connectorID]; !ok {
			reason = "selected connector is unavailable"
		} else if h.Kind == nodes.KindK8sEndpointsUnavailable {
			reason = "selected connector has no Kubernetes endpoint view"
		}
		if reason != "" {
			connectorUnavailable[cluster.ID] = reason
			events = append(events, Event{
				OrgID: orgID, Key: EventKubernetesConnectorDegraded, Severity: SeverityCritical,
				DedupKey: "kubernetes-cluster:" + cluster.ID.String() + ":connector-degraded",
				Subject:  "Kubernetes connector for " + cluster.Name + " requires attention",
				Fields:   map[string]string{"cluster_id": cluster.ID.String(), "cluster_name": cluster.Name, "reason": reason},
				Resource: &ResourceRef{Type: "kubernetes_cluster", ID: cluster.ID.String(), Name: cluster.Name},
			})
		}
		if until, ok := freshness[cluster.ID]; ok && !until.After(now) {
			events = append(events, Event{
				OrgID: orgID, Key: EventKubernetesInventoryStale, Severity: SeverityWarning,
				DedupKey: "kubernetes-cluster:" + cluster.ID.String() + ":inventory-stale",
				Subject:  "Kubernetes inventory for " + cluster.Name + " is stale",
				Fields:   map[string]string{"cluster_id": cluster.ID.String(), "cluster_name": cluster.Name, "fresh_until": until.UTC().Format(time.RFC3339)},
				Resource: &ResourceRef{Type: "kubernetes_cluster", ID: cluster.ID.String(), Name: cluster.Name},
			})
		}
	}
	serviceCount := map[uuid.UUID]int{}
	for _, service := range services {
		unavailable := connectorUnavailable[service.ClusterID] != ""
		if service.ConnectorPoolID.Valid && !service.PoolConnectorEligible {
			unavailable = true
		}
		if unavailable {
			serviceCount[service.ClusterID]++
		}
	}
	for clusterID, count := range serviceCount {
		name := clusterNames[clusterID]
		if name == "" {
			name = clusterID.String()[:8]
		}
		events = append(events, Event{
			OrgID: orgID, Key: EventKubernetesServiceUnavailable, Severity: SeverityCritical,
			DedupKey: "kubernetes-cluster:" + clusterID.String() + ":services-unavailable",
			Subject:  fmt.Sprintf("%d exposed Kubernetes service(s) in %s are unavailable", count, name),
			Fields:   map[string]string{"cluster_id": clusterID.String(), "cluster_name": name, "service_count": fmt.Sprint(count)},
			Resource: &ResourceRef{Type: "kubernetes_cluster", ID: clusterID.String(), Name: name},
		})
	}
	return events
}

func selectedClusterConnector(cluster sqlc.ListK8sClusterConnectorViewsForOrgRow) (uuid.UUID, bool) {
	if cluster.ConnectorPoolID.Valid {
		if !cluster.ActiveConnectorNodeID.Valid {
			return uuid.Nil, false
		}
		return uuid.UUID(cluster.ActiveConnectorNodeID.Bytes), true
	}
	if !cluster.ConnectorNodeID.Valid {
		return uuid.Nil, false
	}
	return uuid.UUID(cluster.ConnectorNodeID.Bytes), true
}

func resolvedSubject(subject string) string {
	if strings.HasPrefix(subject, "Resolved: ") {
		return subject
	}
	return "Resolved: " + subject
}

type NodeProductHealthSource struct {
	q     *sqlc.Queries
	nodes *nodes.Service
	now   func() time.Time
}

func NewNodeProductHealthSource(pool *pgxpool.Pool, nodeService *nodes.Service) *NodeProductHealthSource {
	return &NodeProductHealthSource{q: sqlc.New(pool), nodes: nodeService, now: time.Now}
}

func (s *NodeProductHealthSource) Snapshots(ctx context.Context) ([]ProductHealthSnapshot, error) {
	if s == nil || s.q == nil || s.nodes == nil {
		return nil, fmt.Errorf("gateway and site alert source is not configured")
	}
	orgs, err := s.q.ListOrganizations(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ProductHealthSnapshot, 0, len(orgs))
	var failures []error
	for _, org := range orgs {
		snapshot, err := s.snapshot(ctx, org.ID)
		if err != nil {
			failures = append(failures, organizationFailure(org.ID, err))
			continue
		}
		out = append(out, snapshot)
	}
	return out, errors.Join(failures...)
}

func (s *NodeProductHealthSource) snapshot(ctx context.Context, orgID uuid.UUID) (ProductHealthSnapshot, error) {
	nodeRows, err := s.nodes.ListNodes(ctx, orgID)
	if err != nil {
		return ProductHealthSnapshot{}, err
	}
	active := make([]sqlc.Node, 0, len(nodeRows))
	for _, node := range nodeRows {
		if node.Status == "active" {
			active = append(active, node)
		}
	}
	sites, err := s.q.ListSitesByOrg(ctx, orgID)
	if err != nil {
		return ProductHealthSnapshot{}, err
	}
	siteNames := make(map[uuid.UUID]string, len(sites))
	for _, site := range sites {
		siteNames[site.ID] = site.Name
	}
	health := s.nodes.PolicyHealthForNodes(ctx, orgID, active)
	return ProductHealthSnapshot{OrgID: orgID, Events: gatewaySiteEvents(orgID, active, siteNames, health, s.now().UTC())}, nil
}

func gatewaySiteEvents(orgID uuid.UUID, gatewayRows []sqlc.Node, siteNames map[uuid.UUID]string, health map[uuid.UUID]nodes.PolicyHealth, now time.Time) []Event {
	var events []Event
	offline := func(gateway sqlc.Node) bool {
		return !gateway.LastSeenAt.Valid || now.Sub(gateway.LastSeenAt.Time) >= nodes.ReportFreshnessWindow
	}
	siteName := func(siteID uuid.UUID) string {
		if name := siteNames[siteID]; name != "" {
			return name
		}
		return siteID.String()[:8]
	}
	// SMOKE-FIX-1 F12: site_link_down is ORG-WIDE (the transit hub's liveness, nodes/service.go), so every
	// site gateway carries it when one site's gateway stops. A site is only "without a gateway" when none of
	// ITS gateways reports; a site whose own gateway is fine has a different problem: it cannot reach the
	// others. The two are worded apart so a healthy network is never reported as down.
	siteOrder := []uuid.UUID{}
	online := map[uuid.UUID]bool{}
	linkDown := map[uuid.UUID]nodes.PolicyDegradedKind{}
	for _, gateway := range gatewayRows {
		if !gateway.SiteID.Valid {
			continue
		}
		siteID := uuid.UUID(gateway.SiteID.Bytes)
		if _, seen := online[siteID]; !seen {
			siteOrder = append(siteOrder, siteID)
			online[siteID] = false
		}
		if !offline(gateway) {
			online[siteID] = true
		}
		if kind := health[gateway.ID].Kind; kind == nodes.KindSiteLinkDown || kind == nodes.KindSiteHubDown {
			linkDown[siteID] = kind
		}
	}
	var downSites []string
	for _, siteID := range siteOrder {
		if !online[siteID] {
			downSites = append(downSites, siteName(siteID))
		}
	}
	for _, gateway := range gatewayRows {
		isOffline := offline(gateway)
		if isOffline {
			events = append(events, Event{
				OrgID: orgID, Key: EventGatewayOffline, Severity: SeverityCritical,
				DedupKey: "gateway:" + gateway.ID.String() + ":offline",
				Subject:  "Gateway " + gateway.Name + " is not reporting",
				Fields:   map[string]string{"gateway_id": gateway.ID.String(), "gateway_name": gateway.Name, "threshold_seconds": fmt.Sprint(int(nodes.ReportFreshnessWindow.Seconds()))},
				Resource: &ResourceRef{Type: "gateway", ID: gateway.ID.String(), Name: gateway.Name},
			})
		}
		gatewayHealth := health[gateway.ID]
		if gateway.SiteID.Valid && (gatewayHealth.Kind == nodes.KindSiteLinkDown || gatewayHealth.Kind == nodes.KindSiteHubDown) {
			continue
		}
		if isOffline || gatewayHealth.Kind == nodes.KindHealthy || gatewayHealth.Kind == nodes.KindConverging {
			continue
		}
		events = append(events, Event{
			OrgID: orgID, Key: EventGatewayPolicyDegraded, Severity: gatewayHealthSeverity(gatewayHealth.Kind),
			DedupKey: "gateway:" + gateway.ID.String() + ":policy:" + string(gatewayHealth.Kind),
			Subject:  "Gateway " + gateway.Name + " requires attention",
			Fields:   map[string]string{"gateway_id": gateway.ID.String(), "gateway_name": gateway.Name, "health_kind": string(gatewayHealth.Kind)},
			Resource: &ResourceRef{Type: "gateway", ID: gateway.ID.String(), Name: gateway.Name},
		})
	}
	for _, siteID := range siteOrder {
		kind, down := linkDown[siteID]
		name := siteName(siteID)
		fields := map[string]string{"site_id": siteID.String(), "site_name": name, "health_kind": string(kind)}
		resource := &ResourceRef{Type: "site", ID: siteID.String(), Name: name}
		if !down {
			continue
		}
		if !online[siteID] {
			// Every gateway of this site is silent: the site itself is cut off from the others.
			fields["health_kind"] = "no_gateway_online"
			events = append(events, Event{
				OrgID: orgID, Key: EventSiteLinkDown, Severity: SeverityCritical,
				DedupKey: "site:" + siteID.String() + ":link-down",
				Subject:  "Site " + name + " has no gateway online",
				Fields:   fields, Resource: resource,
			})
			continue
		}
		others := make([]string, 0, len(downSites))
		for _, other := range downSites {
			if other != name {
				others = append(others, other)
			}
		}
		// ALERT-UX-2 D6: this site's own gateway reports, so it is a consequence, never the cause: always a
		// warning. The cause is critical where it is: the silent gateway (gateway.offline) and its site
		// ("has no gateway online"). The link verdict can arrive a scan before the silent gateway crosses
		// its own offline window, so the other site may not be known yet; a notification goes out once per
		// condition, so the first one must already carry the right severity.
		event := Event{
			OrgID: orgID, Key: EventSiteLinkDown, Severity: SeverityWarning,
			DedupKey: "site:" + siteID.String() + ":remote-link-down",
			Subject:  "Site " + name + " cannot reach other sites: the site-to-site link is down",
			Fields:   fields, Resource: resource,
		}
		if len(others) > 0 {
			event.Subject = "Site " + name + " cannot reach " + strings.Join(others, ", ") + ": no gateway is online there"
			// Kept so the resolved message can name them ("can reach Network B again").
			fields["unreachable_sites"] = strings.Join(others, ", ")
		}
		events = append(events, event)
	}
	return events
}

func gatewayHealthSeverity(kind nodes.PolicyDegradedKind) Severity {
	switch kind {
	case nodes.KindCertExpiredCannotReconnect, nodes.KindUnsupportedPolicyVersion, nodes.KindSilentDesync, nodes.KindStuckEnforcing:
		return SeverityCritical
	default:
		return SeverityWarning
	}
}
