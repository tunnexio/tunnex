package session

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// HostBackupRequestWindow is how long the deployment waits between two backups
// asked for from the console (BKP-UX-1 D11). A backup dumps the whole database
// to the server's disk, so the budget is for the installation, not per person,
// and it is counted in Redis so it holds across API replicas.
const HostBackupRequestWindow = 10 * time.Minute

const hostBackupRequestKey = "hostbackup:request"

// HostBackupRequestAllowed takes the deployment's one request for the window.
// When it is already taken, wait is what is left of the window.
func (s *Store) HostBackupRequestAllowed(ctx context.Context) (allowed bool, wait time.Duration, err error) {
	answer, err := s.rdb.Eval(ctx, `if redis.call('SET', KEYS[1], ARGV[2], 'NX', 'PX', ARGV[1]) then return {1, 0} end
return {0, redis.call('PTTL', KEYS[1])}`, []string{hostBackupRequestKey}, HostBackupRequestWindow.Milliseconds(), s.now().UnixMilli()).Int64Slice()
	if err != nil {
		return false, 0, err
	}
	if len(answer) != 2 {
		return false, 0, ErrNotFound
	}
	if answer[0] == 1 {
		return true, 0, nil
	}
	wait = time.Duration(answer[1]) * time.Millisecond
	if wait <= 0 {
		wait = time.Second
	}
	return false, wait, nil
}

// HostBackupRequestedAt is when the request that holds the budget was made, or
// false when none was made inside the window. The console uses it to bridge
// the moment between the host taking a request and saying it is running.
func (s *Store) HostBackupRequestedAt(ctx context.Context) (time.Time, bool, error) {
	ms, err := s.rdb.Get(ctx, hostBackupRequestKey).Int64()
	if errors.Is(err, redis.Nil) {
		return time.Time{}, false, nil
	}
	if err != nil || ms <= 0 {
		return time.Time{}, false, err
	}
	return time.UnixMilli(ms).UTC(), true, nil
}

// HostBackupRequestRelease gives the request back when nothing reached the
// host, so a refusal after the budget was taken does not cost ten minutes.
func (s *Store) HostBackupRequestRelease(ctx context.Context) error {
	return s.rdb.Del(ctx, hostBackupRequestKey).Err()
}
