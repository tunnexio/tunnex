package aiegress

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestConnectAuthenticationAndDestinationRefusal(t *testing.T) {
	p := fixturePolicy(t)
	h, e := NewServer(p, "fixture", "password", DefaultLimits())
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewServer(h)
	defer server.Close()
	for _, tc := range []struct {
		method, target, auth string
		status               int
	}{{"CONNECT", "127.0.0.1:443", "", 407}, {"GET", "/", "Basic Zml4dHVyZTpwYXNzd29yZA==", 405}, {"CONNECT", "127.0.0.1:443", "Basic Zml4dHVyZTpwYXNzd29yZA==", 403}, {"CONNECT", "169.254.169.254:80", "Basic Zml4dHVyZTpwYXNzd29yZA==", 403}} {
		c, e := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		host := tc.target
		if tc.method == "GET" {
			host = "fixture"
		}
		fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nConnection: close\r\n\r\n", tc.method, tc.target, host, tc.auth)
		r, e := http.ReadResponse(bufio.NewReader(c), nil)
		if e != nil {
			t.Fatal(e)
		}
		if r.StatusCode != tc.status {
			t.Fatalf("expected%d got%d", tc.status, r.StatusCode)
		}
		r.Body.Close()
		c.Close()
	}
}

const fixtureAuth = "Basic Zml4dHVyZTpwYXNzd29yZA=="

// pipeDial approves the fixture destination and hands the test the upstream end.
func pipeDial(t *testing.T, p *Policy, upstreams chan<- net.Conn) func(context.Context, string) (net.Conn, error) {
	t.Helper()
	return func(ctx context.Context, target string) (net.Conn, error) {
		_, e := p.addresses(ctx, target, func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "control.internal" {
				return []netip.Addr{netip.MustParseAddr("10.20.3.3")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("10.20.2.3")}, nil
		})
		if e != nil {
			return nil, e
		}
		client, upstream := net.Pipe()
		upstreams <- upstream
		return client, nil
	}
}

func openTunnel(t *testing.T, server *httptest.Server) (net.Conn, *bufio.Reader, int) {
	t.Helper()
	c, e := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT models.internal:443 HTTP/1.1\r\nHost: models.internal:443\r\nProxy-Authorization: %s\r\n\r\n", fixtureAuth)
	reader := bufio.NewReader(c)
	response, e := http.ReadResponse(reader, nil)
	if e != nil {
		t.Fatal(e)
	}
	return c, reader, response.StatusCode
}

func waitSlots(t *testing.T, h *Server, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for len(h.slots) != want && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(h.slots) != want {
		t.Fatalf("tunnels in use = %d, want %d", len(h.slots), want)
	}
}

// AI-EGRESS-1 D1: a tunnel that passes bytes is not closed because of its age.
// The old proxy closed every tunnel a fixed time after it opened, which cut a
// streamed answer and broke a tunnel the engine was about to use again.
func TestAIEGRESS1TunnelOutlivesItsIdleTimeWhileBytesPass(t *testing.T) {
	p := fixturePolicy(t)
	h, _ := NewServer(p, "fixture", "password", Limits{Idle: 1500 * time.Millisecond, Tunnels: 4})
	upstreams := make(chan net.Conn, 1)
	h.dial = pipeDial(t, p, upstreams)
	server := httptest.NewServer(h)
	defer server.Close()
	c, reader, status := openTunnel(t, server)
	defer c.Close()
	if status != 200 {
		t.Fatalf("approved CONNECT refused: %d", status)
	}
	upstream := <-upstreams
	defer upstream.Close()
	// A stream of small chunks for three times the idle time.
	started := time.Now()
	go func() {
		for time.Since(started) < 4500*time.Millisecond {
			if _, e := upstream.Write([]byte("tok ")); e != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		upstream.Write([]byte("done"))
	}()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	var got strings.Builder
	buf := make([]byte, 256)
	for !strings.HasSuffix(got.String(), "done") {
		n, e := reader.Read(buf)
		got.Write(buf[:n])
		if e != nil {
			t.Fatalf("tunnel closed after %s with %d bytes: %v", time.Since(started).Round(time.Millisecond), got.Len(), e)
		}
	}
	if time.Since(started) < 4*time.Second {
		t.Fatal("stream ended early")
	}
	// The tunnel is still usable in the other direction after the stream.
	go c.Write([]byte("ping"))
	ping := make([]byte, 4)
	upstream.SetDeadline(time.Now().Add(2 * time.Second))
	if _, e := io.ReadFull(upstream, ping); e != nil || string(ping) != "ping" {
		t.Fatalf("tunnel not reusable after a long stream: %v", e)
	}
}

// AI-EGRESS-1 D1: a silent tunnel is closed after the idle time and frees its slot.
func TestAIEGRESS1SilentTunnelIsClosedAndFreed(t *testing.T) {
	p := fixturePolicy(t)
	h, _ := NewServer(p, "fixture", "password", Limits{Idle: 200 * time.Millisecond, Tunnels: 4})
	upstreams := make(chan net.Conn, 1)
	h.dial = pipeDial(t, p, upstreams)
	server := httptest.NewServer(h)
	defer server.Close()
	c, reader, status := openTunnel(t, server)
	defer c.Close()
	if status != 200 {
		t.Fatalf("approved CONNECT refused: %d", status)
	}
	upstream := <-upstreams
	defer upstream.Close()
	go func() {
		buf := make([]byte, 4)
		if _, e := io.ReadFull(upstream, buf); e == nil && string(buf) == "ping" {
			upstream.Write([]byte("pong"))
		}
		io.Copy(io.Discard, upstream)
	}()
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, e := io.ReadFull(reader, buf); e != nil || string(buf) != "pong" {
		t.Fatal("tunnel lost payload")
	}
	waitSlots(t, h, 1)
	started := time.Now()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, e := reader.Read(buf); e == nil {
		t.Fatal("silent tunnel delivered bytes")
	}
	if waited := time.Since(started); waited > 2*time.Second {
		t.Fatalf("silent tunnel stayed open for %s", waited)
	}
	waitSlots(t, h, 0)
}

// AI-EGRESS-1 D2, D3: the proxy holds as many tunnels as it was given and
// answers the next one 503, which is what the API reads as "busy".
func TestAIEGRESS1FullProxyAnswersBusy(t *testing.T) {
	p := fixturePolicy(t)
	h, _ := NewServer(p, "fixture", "password", Limits{Idle: time.Minute, Tunnels: 2})
	upstreams := make(chan net.Conn, 2)
	h.dial = pipeDial(t, p, upstreams)
	server := httptest.NewServer(h)
	defer server.Close()
	for i := 0; i < 2; i++ {
		c, _, status := openTunnel(t, server)
		defer c.Close()
		if status != 200 {
			t.Fatalf("tunnel %d refused: %d", i+1, status)
		}
		upstream := <-upstreams
		defer upstream.Close()
	}
	c, _, status := openTunnel(t, server)
	c.Close()
	if status != 503 {
		t.Fatalf("third tunnel of two answered %d, want 503", status)
	}
}

func TestAIEGRESS1LimitsFollowTheGatewaySettings(t *testing.T) {
	env := func(values map[string]string) func(string) string { return func(k string) string { return values[k] } }
	got, e := LoadLimits(env(nil))
	if e != nil || got != (Limits{Idle: 180 * time.Second, Tunnels: 512}) || got != DefaultLimits() {
		t.Fatalf("defaults = %+v, %v", got, e)
	}
	got, e = LoadLimits(env(map[string]string{"TUNNEX_AI_IDLE_TIMEOUT": "10m", "TUNNEX_AI_MAX_CONCURRENT": "1000"}))
	if e != nil || got != (Limits{Idle: 10*time.Minute + 30*time.Second, Tunnels: 2000}) {
		t.Fatalf("set = %+v, %v", got, e)
	}
	if got, e = LoadLimits(env(map[string]string{"TUNNEX_AI_IDLE_TIMEOUT": "45"})); e != nil || got.Idle != 75*time.Second {
		t.Fatalf("seconds = %+v, %v", got, e)
	}
	for _, bad := range []map[string]string{
		{"TUNNEX_AI_IDLE_TIMEOUT": "1s"}, {"TUNNEX_AI_IDLE_TIMEOUT": "31m"}, {"TUNNEX_AI_IDLE_TIMEOUT": "soon"},
		{"TUNNEX_AI_MAX_CONCURRENT": "0"}, {"TUNNEX_AI_MAX_CONCURRENT": "4097"}, {"TUNNEX_AI_MAX_CONCURRENT": "many"},
	} {
		if _, e := LoadLimits(env(bad)); e == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	p := fixturePolicy(t)
	for _, bad := range []Limits{{}, {Idle: time.Second}, {Tunnels: 1}} {
		if _, e := NewServer(p, "fixture", "password", bad); e == nil {
			t.Fatalf("server accepted limits %+v", bad)
		}
	}
}
