package hostupgrade

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
)

// BKP-UX-1 D11. The host tells the control plane which backups exist through
// an index file in the status directory the API mounts read-only, and the API
// asks for a backup through a request file beside the upgrade request. The API
// never sees the backups directory, a dump, a manifest or the master key.

const (
	// MaxBackupItems is the most backups the index lists (newest first).
	MaxBackupItems = 20
	// The index is a few header lines and at most twenty items of well under
	// 200 bytes each. Anything larger was not written by the backup runner.
	maxBackupIndexBytes = 16 << 10
	maxBackupDirLength  = 255
	maxBackupNameLength = 128

	// A request the runner has not picked up after this long was never going to
	// be: the runner starts within seconds and marks the index running.
	staleBackupRequestAfter = 15 * time.Minute

	backupIndexName   = "backups"
	backupRequestName = "backup-request"

	// BackupAuditAction is the deployment audit action of a requested backup.
	BackupAuditAction = "control_plane.backup_requested"
)

var (
	ErrBackupRunning  = errors.New("a host backup is already requested or running")
	ErrUpgradeRunning = errors.New("a host upgrade is requested or running")
)

// Backup states, schedules, kinds and failure reasons the API reports. A value
// the host writes outside these sets is dropped or replaced, never passed on.
const (
	BackupStateIdle    = "idle"
	BackupStateRunning = "running"
	BackupStateFailed  = "failed"

	BackupKindManual     = "manual"
	BackupKindScheduled  = "scheduled"
	BackupKindPreUpgrade = "pre_upgrade"
	BackupKindPreRestore = "pre_restore"

	BackupTimerOn          = "on"
	BackupTimerOff         = "off"
	BackupTimerUnavailable = "unavailable"
	backupReasonFallback   = "backup_failed"
)

var (
	backupTimers  = map[string]bool{BackupTimerOn: true, BackupTimerOff: true, BackupTimerUnavailable: true}
	backupReasons = map[string]bool{"backup_failed": true, "backup_empty": true, "backup_verification_failed": true,
		"disk_space_low": true, "database_unreachable": true, "upgrade_running": true}
)

type BackupItem struct {
	Name      string
	Kind      string
	TakenAt   time.Time
	SizeBytes int64
	Verified  bool
}

// Backups is the sanitized view of the host's index. Empty strings and zero
// times mean the host did not say.
type Backups struct {
	Directory string
	// Timer is the systemd timer on the server: on, off or unavailable. The
	// index also carries the schedule and keep its last run read; those are
	// the database's to report, so they are not read here.
	Timer string
	// Bridge is the request unit on the server: on, off or unavailable; empty
	// when the index does not say.
	Bridge            string
	State             string
	ReasonCode        string
	LastSuccessAt     time.Time
	LastFailureAt     time.Time
	LastFailureReason string
	// UpdatedAt is when the host last wrote the index: a backup that is
	// running and an index that stopped changing are told apart by it.
	UpdatedAt time.Time
	// LastRestoreAt and LastRestoreDump say when this database was last
	// restored and from which dump (file name only). Zero when never.
	LastRestoreAt   time.Time
	LastRestoreDump string
	Items           []BackupItem
	// RestoreTest is the last restore test the host recorded (BKP-UX-3 D6).
	RestoreTest RestoreTestRecord
}

type BackupAuditFunc func(ctx context.Context, actor, requestID uuid.UUID) error

func SQLBackupAudit(q AuditStore) BackupAuditFunc {
	return func(ctx context.Context, actor, requestID uuid.UUID) error {
		targetType := "control_plane_backup"
		targetID := requestID.String()
		metadata, err := json.Marshal(map[string]any{"kind": BackupKindManual})
		if err != nil {
			return err
		}
		_, err = q.InsertAuditLog(ctx, sqlc.InsertAuditLogParams{
			OrgID: pgtype.UUID{}, ActorUserID: pgtype.UUID{Bytes: actor, Valid: true},
			Action: BackupAuditAction, TargetType: &targetType, TargetID: &targetID, Metadata: metadata,
		})
		return err
	}
}

// WithBackupAudit sets the recorder a backup request must commit to before the
// host can see it. Without one, RequestBackup refuses.
func (s *Service) WithBackupAudit(audit BackupAuditFunc) *Service {
	if s != nil {
		s.backupAudit = audit
	}
	return s
}

// The two files are siblings of the upgrade bridge's files, in the directories
// the installer already mounts: no new configuration.
func (s *Service) backupIndexPath() string {
	return filepath.Join(filepath.Dir(s.statusPath), backupIndexName)
}

func (s *Service) backupRequestPath() string {
	return filepath.Join(filepath.Dir(s.requestPath), backupRequestName)
}

// Backups reads the host's index. A missing index is an install that has not
// taken a backup yet: no items, state idle. A pending request from the console
// reads as a running backup until the runner removes it; one the runner never
// picked up is removed here after fifteen minutes.
func (s *Service) Backups() (Backups, error) {
	if !s.Available() {
		return Backups{}, ErrUnavailable
	}
	index, err := readBackupIndex(s.backupIndexPath())
	if err != nil {
		return Backups{}, err
	}
	now := s.now()
	// A dump that is running refreshes updated_at about once a minute. One that
	// stopped doing so is dead, and must not block the next backup forever.
	if index.State == BackupStateRunning && !index.UpdatedAt.IsZero() && now.Sub(index.UpdatedAt) > staleBackupRequestAfter {
		index.State, index.ReasonCode = BackupStateFailed, backupReasonFallback
	}
	s.removeStaleBackupStaging(now)
	info, err := os.Lstat(s.backupRequestPath())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return Backups{}, ErrInvalid
	case index.State != BackupStateRunning && now.Sub(info.ModTime()) > staleBackupRequestAfter:
		// The host never picked this request up. It must not block the next one
		// forever; the state is then what the index says.
		if err := os.Remove(s.backupRequestPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			index.State, index.ReasonCode = BackupStateRunning, ""
		}
	default:
		index.State, index.ReasonCode = BackupStateRunning, ""
	}
	return index, nil
}

// removeStaleBackupStaging removes staging files a crashed request left
// behind. A staging file lives for milliseconds; fifteen minutes is never one
// in use.
func (s *Service) removeStaleBackupStaging(now time.Time) {
	left, err := filepath.Glob(s.backupRequestPath() + ".pending.*")
	if err != nil {
		return
	}
	for _, name := range left {
		if info, err := os.Lstat(name); err == nil && info.Mode().IsRegular() && now.Sub(info.ModTime()) > staleBackupRequestAfter {
			_ = os.Remove(name)
		}
	}
}

// Requestable reports whether the host can take a request from the console:
// its request unit is installed and enabled for this installation. An index
// written before the host said so keeps the earlier behaviour.
func (b Backups) Requestable() bool {
	return b.Bridge != BackupTimerOff && b.Bridge != BackupTimerUnavailable
}

// BackupRefusal reports why a backup cannot be requested now, or nil. It writes
// nothing, so a caller can check it before charging a request budget.
func (s *Service) BackupRefusal() error {
	index, err := s.Backups()
	if err != nil {
		return err
	}
	if !index.Requestable() {
		return ErrUnavailable
	}
	// An upgrade takes its own backup and restarts the stack; the two never
	// run together. A request file that cannot be read still counts.
	if _, err := os.Lstat(s.requestPath); err == nil {
		return ErrUpgradeRunning
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrInvalid
	}
	if upgrade, err := readStatus(s.statusPath); err == nil && upgradeActive(upgrade.State) {
		return ErrUpgradeRunning
	}
	if index.State == BackupStateRunning {
		return ErrBackupRunning
	}
	return nil
}

func upgradeActive(state string) bool {
	switch state {
	case "requested", "verifying", "backing_up", "preflight", "pulling", "restarting", "health_check":
		return true
	}
	return false
}

// RequestBackup asks the host runner for one backup. The request names nothing:
// no file, directory, note or command, only who asked and when. It is
// published atomically and never replaces a request that is still pending, and
// it is audited only once it is the published request: a request that lost the
// race leaves no audit row. If the audit row cannot be written the request is
// withdrawn.
func (s *Service) RequestBackup(ctx context.Context, actor uuid.UUID) (uuid.UUID, error) {
	if !s.Available() {
		return uuid.Nil, ErrUnavailable
	}
	if actor == uuid.Nil {
		return uuid.Nil, ErrInvalid
	}
	if err := s.BackupRefusal(); err != nil {
		return uuid.Nil, err
	}
	if s.backupAudit == nil {
		return uuid.Nil, errors.New("audit host backup request: recorder unavailable")
	}
	target := s.backupRequestPath()
	requestID := uuid.New()
	pending := target + ".pending." + requestID.String()
	f, err := os.OpenFile(pending, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return uuid.Nil, fmt.Errorf("create host backup request: %w", err)
	}
	cleanup := true
	defer func() {
		_ = f.Close()
		if cleanup {
			_ = os.Remove(pending)
		}
	}()
	_, err = fmt.Fprintf(f, "request_id=%s\nrequested_by=%s\ncreated_at=%s\n", requestID, actor, s.now().UTC().Format(time.RFC3339))
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("write host backup request: %w", err)
	}
	// A hard link fails when the name exists, so two requests cannot both win
	// and a pending request is never overwritten.
	if err := os.Link(pending, target); err != nil {
		if errors.Is(err, os.ErrExist) {
			return uuid.Nil, ErrBackupRunning
		}
		return uuid.Nil, fmt.Errorf("publish host backup request: %w", err)
	}
	if err := os.Remove(pending); err != nil {
		return uuid.Nil, fmt.Errorf("remove host backup staging request: %w", err)
	}
	cleanup = false
	if err := s.backupAudit(ctx, actor, requestID); err != nil {
		_ = os.Remove(target)
		return uuid.Nil, fmt.Errorf("audit host backup request: %w", err)
	}
	return requestID, nil
}

// readBackupIndex parses the host's index as untrusted input. A line that is
// not understood is dropped; nothing from the file reaches an error.
func readBackupIndex(indexPath string) (Backups, error) {
	index := Backups{State: BackupStateIdle}
	info, err := os.Stat(indexPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return index, nil
		}
		return Backups{}, ErrInvalid
	}
	if !info.Mode().IsRegular() || info.Size() > maxBackupIndexBytes {
		return Backups{}, ErrInvalid
	}
	f, err := os.Open(indexPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return index, nil
		}
		return Backups{}, ErrInvalid
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBackupIndexBytes+1))
	if err != nil || len(raw) > maxBackupIndexBytes {
		return Backups{}, ErrInvalid
	}

	seen := map[string]bool{}
	var state, reason, failureReason, restoreDump string
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		if key == "item" {
			if item, ok := parseBackupItem(value); ok && len(index.Items) < MaxBackupItems {
				index.Items = append(index.Items, item)
			}
			continue
		}
		if seen[key] || !backupValue(value) {
			continue
		}
		accepted := true
		switch key {
		case "dir":
			if accepted = backupDirectory(value); accepted {
				index.Directory = value
			}
		case "bridge":
			if accepted = backupTimers[value]; accepted {
				index.Bridge = value
			}
		case "timer":
			if accepted = backupTimers[value]; accepted {
				index.Timer = value
			}
		case "state":
			if accepted = value == BackupStateIdle || value == BackupStateRunning || value == BackupStateFailed; accepted {
				state = value
			}
		case "reason_code":
			reason = value
		case "last_success_at":
			at, err := time.Parse(time.RFC3339, value)
			if accepted = err == nil; accepted {
				index.LastSuccessAt = at.UTC()
			}
		case "last_failure_at":
			at, err := time.Parse(time.RFC3339, value)
			if accepted = err == nil; accepted {
				index.LastFailureAt = at.UTC()
			}
		case "last_failure_reason":
			failureReason = value
		case "updated_at":
			at, err := time.Parse(time.RFC3339, value)
			if accepted = err == nil; accepted {
				index.UpdatedAt = at.UTC()
			}
		case "last_restore_at":
			at, err := time.Parse(time.RFC3339, value)
			if accepted = err == nil; accepted {
				index.LastRestoreAt = at.UTC()
			}
		case "last_restore_dump":
			if accepted = backupFileName(value); accepted {
				restoreDump = value
			}
		default:
			// BKP-UX-3 D6: the restore test's keys; anything else is dropped.
			accepted = index.RestoreTest.accept(key, value)
		}
		if accepted {
			seen[key] = true
		}
	}
	// A line longer than the scanner's buffer cannot fit a file this small, so
	// a scanner error is not expected; treat it as an unreadable index.
	if scanner.Err() != nil {
		return Backups{}, ErrInvalid
	}
	if state != "" {
		index.State = state
	}
	if index.State == BackupStateFailed {
		index.ReasonCode = backupReason(reason)
	}
	if !index.LastFailureAt.IsZero() {
		index.LastFailureReason = backupReason(failureReason)
	}
	// The host leaves the dump name empty when it does not fit the alphabet;
	// the restore is still a restore.
	if !index.LastRestoreAt.IsZero() {
		index.LastRestoreDump = restoreDump
	}
	index.RestoreTest = index.RestoreTest.normalized()
	return index, nil
}

func backupReason(code string) string {
	if backupReasons[code] {
		return code
	}
	return backupReasonFallback
}

// backupValue is the index's value alphabet: [A-Za-z0-9:_.+/-]*.
func backupValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == ':', c == '_', c == '.', c == '+', c == '/', c == '-':
		default:
			return false
		}
	}
	return true
}

// backupDirectory accepts one clean absolute path: the only path the API ever
// shows, so an operator knows where to look on the server.
func backupDirectory(value string) bool {
	return len(value) > 1 && len(value) <= maxBackupDirLength && strings.HasPrefix(value, "/") &&
		path.Clean(value) == value && !strings.Contains(value, "..")
}

// backupFileName accepts a file name, never a path.
func backupFileName(name string) bool {
	return name != "" && len(name) <= maxBackupNameLength && backupValue(name) && !strings.Contains(name, "/") &&
		!strings.HasPrefix(name, ".")
}

// backupDumpName accepts the name of a listed dump.
func backupDumpName(name string) bool {
	return backupFileName(name) && strings.HasSuffix(name, ".dump")
}

// parseBackupItem reads `name|kind|taken_at|size|verified`.
func parseBackupItem(value string) (BackupItem, bool) {
	fields := strings.Split(value, "|")
	if len(fields) != 5 {
		return BackupItem{}, false
	}
	for _, field := range fields {
		if field == "" || !backupValue(field) {
			return BackupItem{}, false
		}
	}
	name := fields[0]
	if !backupDumpName(name) {
		return BackupItem{}, false
	}
	kind := fields[1]
	switch kind {
	case BackupKindManual, BackupKindScheduled, BackupKindPreUpgrade, BackupKindPreRestore:
	default:
		// A pre-upgrade backup is named after its upgrade request.
		if _, err := uuid.Parse(kind); err != nil {
			return BackupItem{}, false
		}
		kind = BackupKindPreUpgrade
	}
	takenAt, err := time.Parse(time.RFC3339, fields[2])
	if err != nil {
		return BackupItem{}, false
	}
	size, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil || size < 0 {
		return BackupItem{}, false
	}
	return BackupItem{Name: name, Kind: kind, TakenAt: takenAt.UTC(), SizeBytes: size, Verified: fields[4] == "verified"}, true
}
