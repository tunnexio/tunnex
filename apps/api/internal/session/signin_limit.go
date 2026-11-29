package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// Failed password sign-in budgets (AUTH-SEC-1). Charged only by failures. The account budget is tied
// to the caller's address: a budget on the account alone would let anyone lock a person out by
// guessing against their email.
const (
	SignInFailureWindow       = 15 * time.Minute
	SignInPairFailureLimit    = 10
	SignInAddressFailureLimit = 50
)

func signInAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return "unknown"
	}
	return address
}

// The email is hashed: the store holds no addresses of people, and long input cannot grow a key.
func signInPairKey(email, address string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return "signin:fail:pair:" + hex.EncodeToString(sum[:16]) + ":" + signInAddress(address)
}

func signInAddressKey(address string) string { return "signin:fail:addr:" + signInAddress(address) }

// SignInAllowed reports whether a password sign-in for email from address may be attempted. When it
// may not, wait is how long until the spent budget resets.
func (s *Store) SignInAllowed(ctx context.Context, email, address string) (allowed bool, wait time.Duration, err error) {
	for _, budget := range []struct {
		key   string
		limit int
	}{{signInPairKey(email, address), SignInPairFailureLimit}, {signInAddressKey(address), SignInAddressFailureLimit}} {
		n, e := s.rdb.Get(ctx, budget.key).Int()
		if e != nil && !errors.Is(e, redis.Nil) {
			return false, 0, e
		}
		if n < budget.limit {
			continue
		}
		ttl, e := s.rdb.PTTL(ctx, budget.key).Result()
		if e != nil {
			return false, 0, e
		}
		// The key expired between the two reads, or carries no expiry: never report "wait for ever".
		if ttl <= 0 {
			ttl = time.Second
		}
		if ttl > wait {
			wait = ttl
		}
	}
	return wait == 0, wait, nil
}

// RecordSignInFailure charges one failed sign-in to both budgets; each window starts at its first failure.
func (s *Store) RecordSignInFailure(ctx context.Context, email, address string) error {
	for _, key := range []string{signInPairKey(email, address), signInAddressKey(address)} {
		if _, err := s.rdb.Eval(ctx, `local v = redis.call('INCR', KEYS[1])
if v == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return v`, []string{key}, SignInFailureWindow.Milliseconds()).Int(); err != nil {
			return err
		}
	}
	return nil
}

// ClearSignInFailures forgets the failures of one email from one address after it signed in. The
// address budget is left: other accounts guessed from that address stay counted.
func (s *Store) ClearSignInFailures(ctx context.Context, email, address string) error {
	return s.rdb.Del(ctx, signInPairKey(email, address)).Err()
}
