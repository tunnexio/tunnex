package serveraccess

import "testing"

// SMOKE-FIX-1 F16: a session the gateway ended is recorded as the gateway's doing (with its own reason
// when it sent one), and a session the person closed keeps "terminal_closed".
func TestGatewayEndReason(t *testing.T) {
	l := &liveSession{attached: make(chan struct{}), done: make(chan struct{})}
	// A clean shell exit ends the stream with no reason: neutral, not a failure.
	if got := gatewayEndReason(l, ""); got != ServerSessionEnded {
		t.Fatalf("stream end = %q", got)
	}
	if got := gatewayEndReason(l, "ssh_authentication_failed"); got != "ssh_authentication_failed" {
		t.Fatalf("reported = %q", got)
	}
	if got := gatewayEndReason(l, "raw ssh: handshake failed: secret detail"); got != ServerSessionEnded {
		t.Fatalf("unbounded reason passed through: %q", got)
	}
	closedByBrowser(l)
	l.close()
	if got := gatewayEndReason(l, ""); got != "terminal_closed" {
		t.Fatalf("after the browser closed = %q", got)
	}
}
