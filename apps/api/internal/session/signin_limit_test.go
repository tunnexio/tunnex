package session

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// AUTH-SEC-1 D1: failed sign-ins are limited per account and address, and per address.
func TestSignInFailureBudgets(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	s := NewWithClient(rdb, time.Hour, 24*time.Hour)
	ctx := context.Background()
	allowed := func(email, address string) (bool, time.Duration) {
		t.Helper()
		ok, wait, err := s.SignInAllowed(ctx, email, address)
		if err != nil {
			t.Fatal(err)
		}
		return ok, wait
	}
	fail := func(email, address string, times int) {
		t.Helper()
		for i := 0; i < times; i++ {
			if err := s.RecordSignInFailure(ctx, email, address); err != nil {
				t.Fatal(err)
			}
		}
	}

	fail("ada@example.test", "203.0.113.1", SignInPairFailureLimit-1)
	if ok, _ := allowed("ada@example.test", "203.0.113.1"); !ok {
		t.Fatal("refused below the limit")
	}
	fail("ada@example.test", "203.0.113.1", 1)
	ok, wait := allowed("ada@example.test", "203.0.113.1")
	if ok || wait <= 0 || wait > SignInFailureWindow {
		t.Fatalf("at the limit: allowed=%v wait=%s", ok, wait)
	}
	// Spelling of the email does not open a second budget.
	if ok, _ := allowed("  ADA@Example.test ", "203.0.113.1"); ok {
		t.Fatal("another spelling of the email was allowed")
	}
	// The same person from another address is not locked out, and another person from this address is not.
	if ok, _ := allowed("ada@example.test", "203.0.113.2"); !ok {
		t.Fatal("the person was locked out from another address")
	}
	if ok, _ := allowed("grace@example.test", "203.0.113.1"); !ok {
		t.Fatal("another account was refused below the address limit")
	}
	// The window starts at the first failure: time passing shortens the wait and then ends it.
	mr.FastForward(SignInFailureWindow - time.Minute)
	if ok, wait := allowed("ada@example.test", "203.0.113.1"); ok || wait > time.Minute {
		t.Fatalf("late in the window: allowed=%v wait=%s", ok, wait)
	}
	mr.FastForward(time.Minute + time.Second)
	if ok, _ := allowed("ada@example.test", "203.0.113.1"); !ok {
		t.Fatal("the budget did not reset after the window")
	}

	// A successful sign-in clears the account and address budget, not the address budget.
	fail("ada@example.test", "203.0.113.3", SignInPairFailureLimit)
	if err := s.ClearSignInFailures(ctx, "ada@example.test", "203.0.113.3"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := allowed("ada@example.test", "203.0.113.3"); !ok {
		t.Fatal("still refused after a successful sign-in")
	}
	if n, _ := rdb.Get(ctx, signInAddressKey("203.0.113.3")).Int(); n != SignInPairFailureLimit {
		t.Fatalf("the address budget was cleared: %d", n)
	}

	// Many emails from one address: the address budget ends it for every email.
	for i := 0; i < SignInAddressFailureLimit; i++ {
		fail(strings.Repeat("x", i+1)+"@example.test", "198.51.100.9", 1)
	}
	if ok, wait := allowed("never-tried@example.test", "198.51.100.9"); ok || wait <= 0 {
		t.Fatal("the address budget did not stop a new email")
	}
	if ok, _ := allowed("never-tried@example.test", "198.51.100.10"); !ok {
		t.Fatal("another address was refused")
	}

	// Callers with no known address share one budget; the key never carries the email or grows with it.
	fail(strings.Repeat("long", 5000)+"@example.test", "", 1)
	for _, key := range mr.Keys() {
		if strings.Contains(key, "@") || len(key) > 120 {
			t.Fatalf("key %q", key)
		}
	}
	if n, _ := rdb.Get(ctx, signInAddressKey("")).Int(); n != 1 || signInAddressKey("") != "signin:fail:addr:unknown" {
		t.Fatalf("unknown address budget: %d", n)
	}
}

func TestSignInLimitFailsClosedWhenTheStoreIsDown(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	s := NewWithClient(rdb, time.Hour, 24*time.Hour)
	mr.Close()
	if ok, _, err := s.SignInAllowed(context.Background(), "ada@example.test", "203.0.113.1"); err == nil || ok {
		t.Fatalf("allowed=%v err=%v with the store down", ok, err)
	}
}
