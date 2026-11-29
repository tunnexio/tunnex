package alerts

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

type conditionStore struct {
	offline, denies, expiry, rotations, drift []Condition
	driftErr                                  error
}

func (s conditionStore) OfflineAgents(context.Context) ([]Condition, error)  { return s.offline, nil }
func (s conditionStore) DenialSpikes(context.Context) ([]Condition, error)   { return s.denies, nil }
func (s conditionStore) ExpiringAccess(context.Context) ([]Condition, error) { return s.expiry, nil }
func (s conditionStore) FailedRotations(context.Context) ([]Condition, error) {
	return s.rotations, nil
}
func (s conditionStore) ConfigurationDrift(context.Context) ([]Condition, error) {
	return s.drift, s.driftErr
}

type recordedPublisher struct{ events []Event }

func (p *recordedPublisher) Publish(_ context.Context, event Event) error {
	p.events = append(p.events, event)
	return event.Validate()
}

func orgList(ids ...uuid.UUID) func(context.Context) ([]uuid.UUID, error) {
	return func(context.Context) ([]uuid.UUID, error) { return ids, nil }
}

// OBS-ALERT-1 D1: every agent condition names its agent as the resource, so the outbox records it
// and the alert centre can list it whether or not anything is delivered.
func TestAgentSourceSnapshotsEveryConditionWithItsAgent(t *testing.T) {
	t.Parallel()
	org, quiet, agent := uuid.New(), uuid.New(), uuid.New()
	condition := func(reason string) Condition {
		return Condition{OrgID: org, DeviceID: agent, Name: "build-agent", Count: 20, Deadline: time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC), Reason: reason}
	}
	store := conditionStore{offline: []Condition{condition("offline")}, denies: []Condition{condition("denial-spike")}, expiry: []Condition{condition("request-1")},
		rotations: []Condition{condition("wireguard")}, drift: []Condition{condition("apply_failed")}}
	snapshots, err := NewAgentProductHealthSource(store, orgList(org, quiet)).Snapshots(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// The organization with no condition still gets a snapshot: that empty snapshot is what resolves.
	if len(snapshots) != 2 || snapshots[0].OrgID != org || snapshots[1].OrgID != quiet || len(snapshots[1].Events) != 0 {
		t.Fatalf("snapshots=%#v", snapshots)
	}
	keys := map[EventKey]Event{}
	for _, event := range snapshots[0].Events {
		if err := event.Validate(); err != nil {
			t.Fatal(err)
		}
		if event.Resource == nil || event.Resource.Type != "agent" || event.Resource.ID != agent.String() || event.Resource.Name != "build-agent" {
			t.Fatalf("%s has no agent resource: %#v", event.Key, event.Resource)
		}
		keys[event.Key] = event
	}
	if len(keys) != len(AgentKeys()) {
		t.Fatalf("keys=%v", keys)
	}
	for _, key := range AgentKeys() {
		if _, ok := keys[key]; !ok {
			t.Fatalf("missing %s", key)
		}
	}
	if offline := keys[EventAgentOffline]; offline.Fields["threshold_seconds"] != "60" || offline.Subject != "Agent build-agent has been offline for at least one minute" {
		t.Fatalf("offline event = %#v, want one-minute threshold", offline)
	}
	drift := keys[EventAgentConfigurationDrift]
	if drift.DedupKey != "agent:"+agent.String()+":configuration_drift" || drift.Fields["error_code"] != "apply_failed" || drift.Fields["revision"] != "20" {
		t.Fatalf("drift event = %#v", drift)
	}
	// The runtime report publishes the same alert: one row, not two.
	if immediate := DriftEvent(org, agent, "", "apply_failed", 20); immediate.DedupKey != drift.DedupKey || immediate.Key != drift.Key || immediate.Validate() != nil {
		t.Fatalf("the immediate drift event differs: %#v", immediate)
	}
}

// A read that fails gives no snapshot at all: nothing may be resolved on missing evidence.
func TestAgentSourceFailsWholeWhenAReadFails(t *testing.T) {
	t.Parallel()
	org := uuid.New()
	store := conditionStore{offline: []Condition{{OrgID: org, DeviceID: uuid.New(), Name: "a"}}, driftErr: errors.New("read failed")}
	snapshots, err := NewAgentProductHealthSource(store, orgList(org)).Snapshots(context.Background())
	if err == nil || len(snapshots) != 0 {
		t.Fatalf("snapshots=%#v err=%v", snapshots, err)
	}
}

// An agent that comes back is resolved by the shared scanner, as a gateway is.
func TestAgentConditionResolvesWhenNoLongerObserved(t *testing.T) {
	t.Parallel()
	org, agent := uuid.New(), uuid.New()
	was := offlineEvent(Condition{OrgID: org, DeviceID: agent, Name: "build-agent"})
	publisher := &lifecycleRecorder{active: []Event{was}}
	scanner := NewScopedProductConditionScanner(NewAgentProductHealthSource(conditionStore{}, orgList(org)), publisher, AgentKeys())
	if err := scanner.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(publisher.published) != 1 || publisher.published[0].State != EventStateResolved || publisher.published[0].DedupKey != was.DedupKey {
		t.Fatalf("published=%#v", publisher.published)
	}
	if len(publisher.listedKeys) != len(AgentKeys()) {
		t.Fatalf("reconciled against %v", publisher.listedKeys)
	}
}
