package serveraccess

import (
	"errors"
	"net"
	"testing"

	"github.com/tunnexio/tunnex/packages/apptransport/terminalwire"
)

// SMOKE-FIX-1 F16: a refused channel back to the control plane is a network error too, but it must not
// be reported as "the gateway could not reach the server".
func TestStageFailuresAreNotReportedAsSSH(t *testing.T) {
	channel := stageError{"gateway_channel_failed", "channel", &net.OpError{Op: "dial", Err: errors.New("refused")}}
	if got := classifyResult(channel); got != "gateway_channel_failed" {
		t.Fatalf("channel failure = %q", got)
	}
	if got := classifyResult(&net.OpError{Op: "dial", Err: errors.New("refused")}); got != "ssh_unreachable" {
		t.Fatalf("ssh dial failure = %q", got)
	}
	for _, result := range []string{"gateway_material_refused", "gateway_lease_invalid", "gateway_channel_failed", "gateway_destination_refused"} {
		if reason, ok := terminalwire.ResultReason(result); !ok || reason != result {
			t.Fatalf("%s is not an accepted result", result)
		}
	}
	if failureStage(channel) != "channel" || failureStage(errors.New("x")) != "ssh" {
		t.Fatal("stage")
	}
}
