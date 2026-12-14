package session

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// BKP-UX-1 D11: one backup request in ten minutes for the whole deployment.
func TestHostBackupRequestBudget(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	s := NewWithClient(rdb, time.Hour, 24*time.Hour)
	ctx := context.Background()

	if ok, wait, err := s.HostBackupRequestAllowed(ctx); err != nil || !ok || wait != 0 {
		t.Fatalf("first request refused: ok=%v wait=%v err=%v", ok, wait, err)
	}
	if at, found, err := s.HostBackupRequestedAt(ctx); err != nil || !found || time.Since(at) > time.Minute || time.Since(at) < 0 {
		t.Fatalf("requested at = %v, %v, %v", at, found, err)
	}
	ok, wait, err := s.HostBackupRequestAllowed(ctx)
	if err != nil || ok {
		t.Fatalf("second request inside the window was allowed (err %v)", err)
	}
	if wait <= 0 || wait > HostBackupRequestWindow {
		t.Fatalf("wait %v, want within the window", wait)
	}
	// A refused request does not extend the window.
	mr.FastForward(9 * time.Minute)
	if ok, later, _ := s.HostBackupRequestAllowed(ctx); ok || later <= 0 || later > time.Minute {
		t.Fatalf("after nine minutes: ok=%v wait=%v", ok, later)
	}
	mr.FastForward(time.Minute + time.Second)
	if ok, wait, err = s.HostBackupRequestAllowed(ctx); err != nil || !ok || wait != 0 {
		t.Fatalf("the budget did not reset after the window: ok=%v wait=%v err=%v", ok, wait, err)
	}
	// A request the host never received gives the budget back.
	if err := s.HostBackupRequestRelease(ctx); err != nil {
		t.Fatal(err)
	}
	if _, found, err := s.HostBackupRequestedAt(ctx); err != nil || found {
		t.Fatalf("a released request is still remembered: %v, %v", found, err)
	}
	if ok, _, _ = s.HostBackupRequestAllowed(ctx); !ok {
		t.Fatal("a released budget still refused")
	}
	// A budget that cannot be read is an error, never an allowance.
	mr.Close()
	if ok, _, err = s.HostBackupRequestAllowed(ctx); err == nil || ok {
		t.Fatal("an unreachable store allowed a request")
	}
}
