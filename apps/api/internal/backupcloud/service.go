package backupcloud

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/objectstore"
)

// Audit actions (D4). Their metadata never holds a secret, an endpoint or a bucket.
const (
	AuditDestinationUpdated = "control_plane.backup_destination_updated"
	AuditDestinationTested  = "control_plane.backup_destination_tested"
)

// SettingsStore is the part of sqlc.Queries the service uses.
type SettingsStore interface {
	GetSystemSetting(ctx context.Context, key string) (string, error)
	SetBackupDestination(ctx context.Context, arg sqlc.SetBackupDestinationParams) (int64, error)
	ClearBackupDestination(ctx context.Context, arg sqlc.ClearBackupDestinationParams) (int64, error)
	InsertAuditLog(ctx context.Context, arg sqlc.InsertAuditLogParams) (sqlc.AuditLog, error)
}

// ErrUnreadable is a saved destination this server's master key cannot open.
var ErrUnreadable = errUnreadableSetting

// Service reads and changes the destination setting, and tests a destination.
type Service struct {
	q             SettingsStore
	sealer        Sealer
	allowInsecure bool
	probeTimeout  time.Duration
	open          func(Destination) (objects, error)
}

// NewService returns the destination service. allowInsecure is
// AllowInsecureLoopback() in production.
func NewService(q SettingsStore, sealer Sealer, allowInsecure bool) *Service {
	s := &Service{q: q, sealer: sealer, allowInsecure: allowInsecure, probeTimeout: 30 * time.Second}
	s.open = func(d Destination) (objects, error) {
		return objectstore.Open(d.objectConfig(), s.allowInsecure)
	}
	return s
}

// Load returns the saved destination, and whether there is one.
func (s *Service) Load(ctx context.Context) (Destination, bool, error) {
	if s == nil || s.q == nil {
		return Destination{}, false, nil
	}
	sealed, err := s.q.GetSystemSetting(ctx, SettingKey)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && sealed == "" {
		return Destination{}, false, nil
	}
	if err != nil {
		return Destination{}, false, err
	}
	d, err := OpenDestination(s.sealer, sealed)
	if err != nil {
		return Destination{}, true, ErrUnreadable
	}
	return d, true, nil
}

func (s *Service) savedForMerge(ctx context.Context) (Destination, bool, error) {
	saved, have, err := s.Load(ctx)
	if errors.Is(err, ErrUnreadable) {
		// A setting the key cannot open is replaced; nothing of it is reused.
		return Destination{}, false, nil
	}
	return saved, have, err
}

// Save stores the destination a change asks for, or removes it for provider
// none, with its audit row in the same statement. It returns the saved
// destination (zero and false after a removal).
func (s *Service) Save(ctx context.Context, actor uuid.UUID, in Input) (Destination, bool, error) {
	saved, have, err := s.savedForMerge(ctx)
	if err != nil {
		return Destination{}, false, err
	}
	previous := ""
	if have {
		previous = saved.Provider
	}
	if in.Provider == ProviderNone {
		meta, _ := json.Marshal(map[string]any{"provider": ProviderNone, "previous_provider": previous})
		if _, err := s.q.ClearBackupDestination(ctx, sqlc.ClearBackupDestinationParams{ActorUserID: actor, Metadata: meta}); err != nil {
			return Destination{}, false, err
		}
		return Destination{}, false, nil
	}
	if err := raiseNeedsSecret(in, saved, have); err != nil {
		return Destination{}, false, err
	}
	d := Merge(in, saved, have)
	if err := d.Validate(s.allowInsecure); err != nil {
		return Destination{}, false, err
	}
	sealed, err := SealDestination(s.sealer, d)
	if err != nil {
		return Destination{}, false, err
	}
	meta, err := json.Marshal(map[string]any{"provider": d.Provider, "previous_provider": previous, "lock_days": d.LockDays,
		"keep_in_cloud": d.KeepInCloud, "credentials_replaced": in.SecretAccessKey != nil || in.AccountKey != nil})
	if err != nil {
		return Destination{}, false, err
	}
	if _, err := s.q.SetBackupDestination(ctx, sqlc.SetBackupDestinationParams{Sealed: sealed, ActorUserID: actor, Metadata: meta}); err != nil {
		return Destination{}, false, err
	}
	return d, true, nil
}

// TestResult is what a test connection learned.
type TestResult struct {
	CanDelete bool
}

// Test probes the destination a change describes (the saved one merged with
// what was typed), without saving it. Passed and failed tests are audited.
func (s *Service) Test(ctx context.Context, actor uuid.UUID, in Input) (TestResult, error) {
	saved, have, err := s.savedForMerge(ctx)
	if err != nil {
		return TestResult{}, err
	}
	if err := raiseNeedsSecret(in, saved, have); err != nil {
		return TestResult{}, err
	}
	d := Merge(in, saved, have)
	defer d.Clear()
	if err := d.Validate(s.allowInsecure); err != nil {
		return TestResult{}, err
	}
	store, err := s.open(d)
	if err != nil {
		return TestResult{}, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, s.probeTimeout)
	res, perr := store.Probe(probeCtx, probeOptions(d))
	cancel()
	result, reason := "passed", ""
	if perr != nil {
		result, reason = "failed", ReasonCode(perr)
	}
	meta, err := json.Marshal(map[string]any{"provider": d.Provider, "result": result, "reason_code": reason, "can_delete": perr == nil && res.CanDelete})
	if err != nil {
		return TestResult{}, err
	}
	target, targetID := "control_plane_backup", "deployment"
	if _, err := s.q.InsertAuditLog(context.WithoutCancel(ctx), sqlc.InsertAuditLogParams{OrgID: pgtype.UUID{},
		ActorUserID: pgtype.UUID{Bytes: actor, Valid: true}, Action: AuditDestinationTested, TargetType: &target, TargetID: &targetID, Metadata: meta}); err != nil {
		return TestResult{}, err
	}
	if perr != nil {
		return TestResult{}, perr
	}
	return TestResult{CanDelete: res.CanDelete}, nil
}
