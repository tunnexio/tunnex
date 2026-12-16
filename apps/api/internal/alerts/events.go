// Package alerts owns F11's typed event vocabulary. It is deliberately
// independent from audit-log action strings: those strings are historical,
// inline values rather than a safe subscription contract.
package alerts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

type EventKey string

const (
	EventAgentOffline                 EventKey = "agent.offline"
	EventAgentDenialSpike             EventKey = "agent.denial_spike"
	EventAgentAccessExpiring          EventKey = "agent.access_expiring"
	EventAgentRotationFailed          EventKey = "agent.rotation_failed"
	EventAgentConfigurationDrift      EventKey = "agent.configuration_drift"
	EventGatewayOffline               EventKey = "gateway.offline"
	EventGatewayPolicyDegraded        EventKey = "gateway.policy_degraded"
	EventSiteLinkDown                 EventKey = "site.link_down"
	EventIPsecTunnelDown              EventKey = "ipsec.tunnel_down"
	EventIPsecConnectionDown          EventKey = "ipsec.connection_down"
	EventIPsecStatusUnavailable       EventKey = "ipsec.status_unavailable"
	EventDeviceOffline                EventKey = "device.offline"
	EventDevicePostureBlocked         EventKey = "device.posture_blocked"
	EventKubernetesConnectorDegraded  EventKey = "kubernetes.connector_degraded"
	EventKubernetesInventoryStale     EventKey = "kubernetes.inventory_stale"
	EventKubernetesServiceUnavailable EventKey = "kubernetes.service_unavailable"
	// EventAgentMCPApprovalPending fires when an "Ask first" MCP call starts
	// waiting for a person (AI-UX-1). Its fields name the agent, tool, server,
	// request and expiry; the call's arguments are never part of an alert.
	EventAgentMCPApprovalPending EventKey = "agent.mcp_approval_pending"
	// EventAIWorkloadStaticKeyExpiring fires 14 and 3 days before a workload's
	// static API key expires (AI-KEYS-1). The key itself is never included.
	EventAIWorkloadStaticKeyExpiring EventKey = "ai_workload.static_key_expiring"
	// EventAIBudgetThreshold fires once per subject, threshold and UTC day when
	// a user group, workload or agent group reaches 50% (info), 80% (warning)
	// or 100% (critical) of its daily cost limit (AI-READY-1).
	EventAIBudgetThreshold EventKey = "ai.budget_threshold"
	// EventAIPriceUnknown fires once per subject, model and UTC day when a
	// model without a price is used under a daily limit with the organization
	// set to "Allow and alert".
	EventAIPriceUnknown EventKey = "ai.price_unknown"
)

// Keys is the closed F11 catalogue. Producers use these values rather than
// duplicating strings alongside audit actions.
func Keys() []EventKey {
	return []EventKey{
		EventAgentOffline,
		EventAgentDenialSpike,
		EventAgentAccessExpiring,
		EventAgentRotationFailed,
		EventAgentConfigurationDrift,
		EventGatewayOffline,
		EventGatewayPolicyDegraded,
		EventSiteLinkDown,
		EventIPsecTunnelDown, EventIPsecConnectionDown, EventIPsecStatusUnavailable,
		EventDeviceOffline,
		EventDevicePostureBlocked,
		EventKubernetesConnectorDegraded,
		EventKubernetesInventoryStale,
		EventKubernetesServiceUnavailable,
		EventAgentMCPApprovalPending,
		EventAIWorkloadStaticKeyExpiring,
		EventAIBudgetThreshold,
		EventAIPriceUnknown,
		// BKP-UX-3 D10: the deployment's backups (backup_conditions.go).
		EventBackupFailed, EventBackupOverdue, EventBackupScheduleNotRunning, EventBackupRestoreTestFailed, EventBackupRestored,
		// BYODB-UX-1 D4, D6: the deployment's database (database_conditions.go).
		EventDatabaseTransactionPooling, EventDatabaseUnreachable,
	}
}

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

type EventState string

const (
	EventStateFiring   EventState = "firing"
	EventStateResolved EventState = "resolved"
)

// ResourceRef identifies the product object whose condition is changing. It
// is deliberately provider-neutral and contains no transport credentials.
type ResourceRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

type Event struct {
	OrgID    uuid.UUID `json:"org_id"`
	Key      EventKey  `json:"key"`
	Severity Severity  `json:"severity"`
	// DedupKey is scoped by the publisher to one persistent condition. The
	// dispatcher will later enforce each destination's cooldown against it.
	DedupKey string `json:"dedup_key"`
	// Subject and Fields are observability data, never a transport secret.
	Subject string            `json:"subject"`
	Fields  map[string]string `json:"fields"`
	// State and Resource are additive for the shared alert centre. Existing
	// agent producers omit them and are normalized to a firing condition.
	State    EventState   `json:"state,omitempty"`
	Resource *ResourceRef `json:"resource,omitempty"`
	// ActiveUntil is set by one-off signals (an approval waiting, a daily limit
	// reached): things that happened, which no scanner can re-read to see them
	// end. The alert centre lists the event as active until this time and then
	// closes it without a notification (OBS-ALERT-1 D2).
	ActiveUntil *time.Time `json:"active_until,omitempty"`
	// OrgName and ObservedAt are stamped at publish (SMOKE-FIX-1 F13) so a delivery can say which
	// organization and since when without a second read. Additive for webhook receivers.
	OrgName    string     `json:"org_name,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	// FirstObservedAt is when the alert centre first observed a condition that is now resolving
	// (ALERT-UX-2 D3), read from its occurrence. With ObservedAt it is the duration a resolved message
	// shows. Omitted when unknown. Additive for webhook receivers.
	FirstObservedAt *time.Time `json:"first_observed_at,omitempty"`
}

func (e Event) normalized() Event {
	if e.State == "" {
		e.State = EventStateFiring
	}
	return e
}

func (e Event) Validate() error {
	e = e.normalized()
	if e.OrgID == uuid.Nil {
		return errors.New("alert event requires organization")
	}
	if !knownKey(e.Key) {
		return fmt.Errorf("unknown alert event key %q", e.Key)
	}
	if e.Severity != SeverityInfo && e.Severity != SeverityWarning && e.Severity != SeverityCritical {
		return fmt.Errorf("unknown alert severity %q", e.Severity)
	}
	if strings.TrimSpace(e.DedupKey) == "" {
		return errors.New("alert event requires dedup key")
	}
	if strings.TrimSpace(e.Subject) == "" {
		return errors.New("alert event requires subject")
	}
	if e.State != EventStateFiring && e.State != EventStateResolved {
		return fmt.Errorf("unknown alert event state %q", e.State)
	}
	if e.ActiveUntil != nil && e.Resource == nil {
		return errors.New("alert event with an end time requires a resource")
	}
	if e.Resource != nil {
		if strings.TrimSpace(e.Resource.Type) == "" || strings.TrimSpace(e.Resource.ID) == "" {
			return errors.New("alert event resource requires type and id")
		}
		if !knownResourceType(e.Resource.Type) {
			return fmt.Errorf("unknown alert resource type %q", e.Resource.Type)
		}
	}
	return nil
}

func knownResourceType(resourceType string) bool {
	switch resourceType {
	case "ipsec_connection", "agent", "gateway", "site", "device", "kubernetes_cluster", "kubernetes_service",
		"ai_workload", "user_group", "agent_group", "control_plane":
		return true
	default:
		return false
	}
}

func knownKey(key EventKey) bool {
	for _, known := range Keys() {
		if key == known {
			return true
		}
	}
	return false
}

// Publisher is the seam producers use. Slice 2 intentionally provides a
// no-op implementation only; the durable outbox publisher lands with the
// dispatcher after the SSRF-safe delivery client exists.
type Publisher interface {
	Publish(context.Context, Event) error
}

type NoopPublisher struct{}

func (NoopPublisher) Publish(_ context.Context, event Event) error {
	return event.Validate()
}

// AISubjectResource names the user group, workload or agent group an AI
// Gateway alert is about. A workload API key is listed under its workload kind.
func AISubjectResource(kind, id, name string) *ResourceRef {
	resourceType := kind
	if kind == "workload" || kind == "workload_key" {
		resourceType = "ai_workload"
	}
	return &ResourceRef{Type: resourceType, ID: id, Name: name}
}

// EndOfUTCDay is when a per-day signal (a daily limit reached) stops being current.
func EndOfUTCDay(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
}
