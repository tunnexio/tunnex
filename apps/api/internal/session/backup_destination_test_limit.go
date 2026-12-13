package session

import (
	"context"
	"time"
)

// BKP-UX-2 F8: a connection test makes the API send requests to an address an
// administrator typed. Six a minute for the deployment, counted in Redis so it
// holds across API replicas.
const (
	BackupDestinationTestWindow     = time.Minute
	BackupDestinationTestsPerWindow = 6
	backupDestinationTestKey        = "hostbackup:destination-test"
)

// BackupDestinationTestAllowed spends one test of the window. When none is
// left, wait is what is left of the window.
func (s *Store) BackupDestinationTestAllowed(ctx context.Context) (allowed bool, wait time.Duration, err error) {
	answer, err := s.rdb.Eval(ctx, `local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return {n, redis.call('PTTL', KEYS[1])}`, []string{backupDestinationTestKey}, BackupDestinationTestWindow.Milliseconds()).Int64Slice()
	if err != nil {
		return false, 0, err
	}
	if len(answer) != 2 {
		return false, 0, ErrNotFound
	}
	if answer[0] <= BackupDestinationTestsPerWindow {
		return true, 0, nil
	}
	wait = time.Duration(answer[1]) * time.Millisecond
	if wait <= 0 {
		wait = time.Second
	}
	return false, wait, nil
}
