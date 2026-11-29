package main

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/aigateway"
	"github.com/tunnexio/tunnex/apps/api/internal/alerts"
)

type keyAlertRecorder struct{ events []alerts.Event }

func (r *keyAlertRecorder) Publish(_ context.Context, e alerts.Event) error {
	r.events = append(r.events, e)
	return e.Validate()
}

// OBS-ALERT-1 D2: one alert per key, about its workload, listed until the key expires. The 3-day
// reminder replaces the 14-day one instead of standing beside it.
func TestStaticKeyExpiryAlertIsOnePerKeyUntilItExpires(t *testing.T) {
	recorder := &keyAlertRecorder{}
	notify := staticKeyExpiryAlerts(recorder)
	expiry := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	key := aigateway.StaticKeyExpiry{Org: uuid.New(), Workload: uuid.New(), Key: uuid.New(), Name: "ci", WorkloadName: "support-bot", ExpiresAt: expiry, DaysLeft: 14}
	if err := notify(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	key.DaysLeft = 3
	if err := notify(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	first, second := recorder.events[0], recorder.events[1]
	if first.DedupKey != second.DedupKey || first.DedupKey != "ai_workload_static_key:"+key.Key.String() {
		t.Fatalf("dedup keys %q %q", first.DedupKey, second.DedupKey)
	}
	if first.Severity != alerts.SeverityWarning || second.Severity != alerts.SeverityCritical {
		t.Fatalf("severities %s %s", first.Severity, second.Severity)
	}
	for _, e := range recorder.events {
		if e.Resource == nil || e.Resource.Type != "ai_workload" || e.Resource.ID != key.Workload.String() || e.Resource.Name != "support-bot" {
			t.Fatalf("resource %+v", e.Resource)
		}
		if e.ActiveUntil == nil || !e.ActiveUntil.Equal(expiry) {
			t.Fatalf("end time %v", e.ActiveUntil)
		}
	}
}
