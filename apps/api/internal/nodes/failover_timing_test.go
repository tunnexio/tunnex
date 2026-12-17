package nodes

import (
	"testing"
	"time"
)

// SSI-11 D1: the served timing is the controller's own constants, in whole seconds. If someone retunes the
// controller, the dashboard follows without a second edit; if someone hard-codes a number here, this fails.
func TestFailoverTimingDerivesFromControllerConstants(t *testing.T) {
	got := FailoverTimings()
	// FAILOVER-FIX-1 D4: the evidence window is the slower of the stall window and the reports it needs.
	want := max(rxStallWindow, time.Duration(rxStallReports)*agentReportInterval)
	if got.StaleAfterSeconds != int(want/time.Second) {
		t.Fatalf("stale_after = %d, want %d", got.StaleAfterSeconds, int(want/time.Second))
	}
	if got.StaleAfterSeconds < int(rxStallWindow/time.Second) || got.StaleAfterSeconds != 60 {
		t.Fatalf("at the default 30s report cadence a stall is ruled after 60s, got %d", got.StaleAfterSeconds)
	}
	if want := failoverDemoteTicks * int(FailoverTickInterval/time.Second); got.DemoteAfterSeconds != want {
		t.Fatalf("demote_after = %d, want %d", got.DemoteAfterSeconds, want)
	}
	if want := failoverRestoreTicks * int(FailoverTickInterval/time.Second); got.RestoreAfterSeconds != want {
		t.Fatalf("restore_after = %d, want %d", got.RestoreAfterSeconds, want)
	}
	if got.RestoreAfterSeconds <= got.DemoteAfterSeconds {
		t.Fatalf("fail-back must be slower than fail-over: restore %d, demote %d", got.RestoreAfterSeconds, got.DemoteAfterSeconds)
	}
}
