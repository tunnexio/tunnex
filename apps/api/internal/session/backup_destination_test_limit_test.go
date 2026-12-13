package session

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// BKP-UX-2 F8: six connection tests a minute for the deployment.
func TestBackupDestinationTestBudget(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	s := NewWithClient(rdb, time.Hour, 24*time.Hour)
	ctx := context.Background()
	for i := 0; i < BackupDestinationTestsPerWindow; i++ {
		if ok, _, err := s.BackupDestinationTestAllowed(ctx); err != nil || !ok {
			t.Fatalf("test %d refused: %v", i+1, err)
		}
	}
	ok, wait, err := s.BackupDestinationTestAllowed(ctx)
	if err != nil || ok || wait <= 0 || wait > BackupDestinationTestWindow {
		t.Fatalf("seventh test: ok=%v wait=%v err=%v", ok, wait, err)
	}
	mr.FastForward(BackupDestinationTestWindow + time.Second)
	if ok, _, err := s.BackupDestinationTestAllowed(ctx); err != nil || !ok {
		t.Fatalf("budget did not reset: %v", err)
	}
}
