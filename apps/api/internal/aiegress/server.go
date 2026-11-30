package aiegress

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Limits bound the tunnels of one proxy. They follow the gateway's own limits
// (AI-EGRESS-1 D1, D2): a tunnel ends when it is silent for Idle, and never
// because of its age, so an answer the gateway still allows is not cut here.
type Limits struct {
	// Idle is how long a tunnel may pass no byte in either direction.
	Idle time.Duration
	// Tunnels is how many tunnels may be open at once.
	Tunnels int
}

const (
	gatewayIdleDefault       = 150 * time.Second
	gatewayConcurrentDefault = 256
	// idleMargin keeps the gateway the one that ends a silent request.
	idleMargin = 30 * time.Second
)

func limitsFor(gatewayIdle time.Duration, gatewayConcurrent int) Limits {
	return Limits{Idle: gatewayIdle + idleMargin, Tunnels: 2 * gatewayConcurrent}
}

func DefaultLimits() Limits { return limitsFor(gatewayIdleDefault, gatewayConcurrentDefault) }

// LoadLimits reads the gateway's TUNNEX_AI_IDLE_TIMEOUT and
// TUNNEX_AI_MAX_CONCURRENT, with the ranges the API accepts. An absent variable
// keeps the default; a malformed or out-of-range value is an error so the proxy
// refuses to start rather than run with an unintended limit.
func LoadLimits(getenv func(string) string) (Limits, error) {
	idle, concurrent := gatewayIdleDefault, gatewayConcurrentDefault
	if raw := strings.TrimSpace(getenv("TUNNEX_AI_IDLE_TIMEOUT")); raw != "" {
		v, err := time.ParseDuration(raw)
		if err != nil {
			if n, e := strconv.Atoi(raw); e == nil {
				v, err = time.Duration(n)*time.Second, nil
			}
		}
		if err != nil || v < 5*time.Second || v > 30*time.Minute {
			return Limits{}, fmt.Errorf("TUNNEX_AI_IDLE_TIMEOUT must be a duration from 5s to 30m0s")
		}
		idle = v
	}
	if raw := strings.TrimSpace(getenv("TUNNEX_AI_MAX_CONCURRENT")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 4096 {
			return Limits{}, fmt.Errorf("TUNNEX_AI_MAX_CONCURRENT must be an integer from 1 to 4096")
		}
		concurrent = v
	}
	return limitsFor(idle, concurrent), nil
}

type Server struct {
	policy *Policy
	auth   string
	slots  chan struct{}
	dial   func(context.Context, string) (net.Conn, error)
	idle   time.Duration
}

func NewServer(policy *Policy, user, password string, limits Limits) (*Server, error) {
	if policy == nil || policy.rules == nil || user == "" || password == "" || strings.ContainsAny(user, ":\r\n") || strings.ContainsAny(password, "\r\n") || limits.Idle <= 0 || limits.Tunnels < 1 {
		return nil, ErrDenied
	}
	return &Server{policy: policy, auth: "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password)), slots: make(chan struct{}, limits.Tunnels), dial: policy.dial, idle: limits.Idle}, nil
}

// tunnel moves the idle deadline of both ends whenever a byte passes.
type tunnel struct {
	client, upstream net.Conn
	idle             time.Duration
	extended         atomic.Int64
}

// extend is called on every read that returned bytes. The deadline is moved at
// most once a second; the idle time is far longer than that.
func (t *tunnel) extend() {
	now := time.Now()
	if last := t.extended.Load(); now.UnixNano()-last < int64(time.Second) || !t.extended.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	deadline := now.Add(t.idle)
	_ = t.client.SetDeadline(deadline)
	_ = t.upstream.SetDeadline(deadline)
}

func (t *tunnel) copy(dst io.Writer, src io.Reader) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			t.extend()
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(s.auth)) != 1 {
		w.Header().Set("Proxy-Authenticate", `Basic realm="custom-egress"`)
		http.Error(w, "proxy authentication required", 407)
		return
	}
	if r.Method != http.MethodConnect || r.URL.Host != r.Host || r.URL.Path != "" || r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "CONNECT required", 405)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "busy", 503)
		return
	}
	upstream, e := s.dial(r.Context(), r.Host)
	if e != nil {
		http.Error(w, "destination denied", 403)
		return
	}
	defer upstream.Close()
	h, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "unavailable", 503)
		return
	}
	client, buf, e := h.Hijack()
	if e != nil {
		return
	}
	defer client.Close()
	t := &tunnel{client: client, upstream: upstream, idle: s.idle}
	t.extend()
	if _, e = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
		return
	}
	if buf.Flush() != nil {
		return
	}
	done := make(chan struct{}, 1)
	go func() {
		t.copy(upstream, buf)
		if c, ok := upstream.(*net.TCPConn); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}()
	t.copy(client, upstream)
	_ = client.Close()
	_ = upstream.Close()
	<-done
}
