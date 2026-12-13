package session

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// Directory listing budget (SSO-UX-1 D10). Each listing of a directory's groups is one request to the
// organization's identity provider with the stored credential, started from a search field. 30 a minute
// per organization and provider is well above a person typing and keeps a script, or a console that
// forgot to debounce, from spending the provider's own request quota. The counter is in Redis, so the
// budget holds across API replicas.
const (
	DirectoryListingLimit  = 30
	DirectoryListingWindow = time.Minute
)

// DirectoryListingAllowed charges one listing and reports whether it is within the budget. When it is
// not, wait is what is left of the window (fixed window, started at the first listing).
func (s *Store) DirectoryListingAllowed(ctx context.Context, org uuid.UUID, provider string) (allowed bool, wait time.Duration, err error) {
	if org == uuid.Nil || provider == "" {
		return false, 0, ErrNotFound
	}
	answer, err := s.rdb.Eval(ctx, `local v = redis.call('INCR', KEYS[1])
if v == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return {v, redis.call('PTTL', KEYS[1])}`, []string{"idpsync:dirlist:" + org.String() + ":" + provider}, DirectoryListingWindow.Milliseconds()).Int64Slice()
	if err != nil {
		return false, 0, err
	}
	if len(answer) != 2 {
		return false, 0, ErrNotFound
	}
	if answer[0] <= DirectoryListingLimit {
		return true, 0, nil
	}
	wait = time.Duration(answer[1]) * time.Millisecond
	if wait <= 0 {
		wait = time.Second
	}
	return false, wait, nil
}
