package session

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// SSO-UX-1 D10: a budget for listing a directory's groups, per organization and provider.
func TestDirectoryListingBudget(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	s := NewWithClient(rdb, time.Hour, 24*time.Hour)
	ctx := context.Background()
	org := uuid.New()
	for i := 0; i < DirectoryListingLimit; i++ {
		ok, wait, err := s.DirectoryListingAllowed(ctx, org, "microsoft")
		if err != nil || !ok || wait != 0 {
			t.Fatalf("listing %d refused: ok=%v wait=%v err=%v", i+1, ok, wait, err)
		}
	}
	ok, wait, err := s.DirectoryListingAllowed(ctx, org, "microsoft")
	if err != nil || ok {
		t.Fatalf("listing past the budget was allowed (err %v)", err)
	}
	// The wait is what is left of the window, so the console can say when to try again.
	if wait <= 0 || wait > DirectoryListingWindow {
		t.Fatalf("wait %v, want within the window", wait)
	}
	mr.FastForward(20 * time.Second)
	if _, later, _ := s.DirectoryListingAllowed(ctx, org, "microsoft"); later <= 0 || later > DirectoryListingWindow-20*time.Second {
		t.Fatalf("wait after 20 seconds is %v", later)
	}
	// Another provider of the organization, and another organization, have their own budgets.
	if ok, _, _ = s.DirectoryListingAllowed(ctx, org, "okta"); !ok {
		t.Fatal("another provider's budget was charged")
	}
	if ok, _, _ = s.DirectoryListingAllowed(ctx, uuid.New(), "microsoft"); !ok {
		t.Fatal("another organization's budget was charged")
	}
	mr.FastForward(DirectoryListingWindow + time.Second)
	if ok, wait, _ = s.DirectoryListingAllowed(ctx, org, "microsoft"); !ok || wait != 0 {
		t.Fatal("the budget did not reset after the window")
	}
	if _, _, err = s.DirectoryListingAllowed(ctx, uuid.Nil, "microsoft"); err == nil {
		t.Fatal("nil organization accepted")
	}
	if _, _, err = s.DirectoryListingAllowed(ctx, org, ""); err == nil {
		t.Fatal("empty provider accepted")
	}
}
