package http

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/backupschedule"
	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
)

// BKP-UX-1 D11. The console reads what the host says about its backups and can
// ask for one. Nothing here reads a dump, a manifest or the backups directory,
// and there is no download, restore or delete: taking the database off the
// server, or replacing it, stays on the server.

func (s apiServer) GetHostBackups(ctx context.Context, _ api.GetHostBackupsRequestObject) (api.GetHostBackupsResponseObject, error) {
	if _, err := requireCPAdmin(ctx); err != nil {
		return nil, err
	}
	body, err := s.hostBackupsBody(ctx)
	if err != nil {
		return nil, err
	}
	return api.GetHostBackups200JSONResponse{Body: body, Headers: api.GetHostBackups200ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}

func (s apiServer) RequestHostBackup(ctx context.Context, _ api.RequestHostBackupRequestObject) (api.RequestHostBackupResponseObject, error) {
	p, err := requireCPAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireHumanSession(p, "Taking a backup from the dashboard"); err != nil {
		return nil, err
	}
	if s.hostUpgrade == nil || !s.hostUpgrade.Available() {
		return nil, hostBackupUnavailable()
	}
	// Refusals that write nothing come first, so they do not spend the budget.
	if err := s.hostUpgrade.BackupRefusal(); err != nil {
		return nil, hostBackupRequestError(err)
	}
	// One request in ten minutes for the installation, counted where every API
	// replica sees it. A budget that cannot be checked refuses.
	if s.sessions == nil {
		return nil, hostBackupUnavailable()
	}
	allowed, wait, err := s.sessions.HostBackupRequestAllowed(ctx)
	if err != nil {
		return nil, hostBackupUnavailable()
	}
	if !allowed {
		limited := apierr.New(http.StatusTooManyRequests, "rate_limited", "A backup was requested a few minutes ago. Wait ten minutes between backups.")
		limited.RetryAfter = int((wait + time.Second - 1) / time.Second)
		return nil, limited
	}
	if _, err := s.hostUpgrade.RequestBackup(ctx, p.UserID); err != nil {
		// Nothing reached the host: give the budget back. A pending request
		// that won the race keeps it.
		if !errors.Is(err, hostupgrade.ErrBackupRunning) {
			_ = s.sessions.HostBackupRequestRelease(context.WithoutCancel(ctx))
		}
		return nil, hostBackupRequestError(err)
	}
	body, err := s.hostBackupsBody(ctx)
	if err != nil {
		return nil, err
	}
	return api.RequestHostBackup202JSONResponse{Body: body, Headers: api.RequestHostBackup202ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}

// UpdateHostBackupSchedule saves the deployment's scheduled-backup setting
// (BKP-UX-1 D9). The server's daily timer reads it through `backupctl
// schedule`; nothing here reaches the host.
func (s apiServer) UpdateHostBackupSchedule(ctx context.Context, req api.UpdateHostBackupScheduleRequestObject) (api.UpdateHostBackupScheduleResponseObject, error) {
	p, err := requireCPAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	setting := backupschedule.Setting{Schedule: string(req.Body.Schedule), Keep: req.Body.Keep}
	if !setting.Valid() {
		return nil, apierr.BadRequest("invalid_request", "schedule must be off, daily, weekly or monthly, and keep a number from 1 to 90")
	}
	// Without the host bridge nothing on this installation would run the schedule.
	if s.hostUpgrade == nil || !s.hostUpgrade.Available() {
		return nil, hostBackupUnavailable()
	}
	if s.system == nil {
		return nil, apierr.New(http.StatusInternalServerError, "settings_unavailable", "deployment settings are unavailable")
	}
	if _, err := s.system.SetBackupSchedule(ctx, sqlc.SetBackupScheduleParams{
		Value: setting.Encode(), ActorUserID: p.UserID, Schedule: setting.Schedule, Keep: int32(setting.Keep),
	}); err != nil {
		return nil, err
	}
	// The setting is saved. An index that cannot be read must not turn that
	// into a failure: answer with the setting and nothing from the host.
	body, err := s.hostBackupsBodyFor(ctx, true)
	if err != nil {
		return nil, err
	}
	return api.UpdateHostBackupSchedule200JSONResponse{Body: body, Headers: api.UpdateHostBackupSchedule200ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}

func hostBackupUnavailable() error {
	return apierr.New(http.StatusServiceUnavailable, "host_backup_unavailable", "Backups cannot be requested from the dashboard on this server. Run ./upgrade.sh --backup on the server.")
}

func hostBackupRequestError(err error) error {
	switch {
	case errors.Is(err, hostupgrade.ErrBackupRunning):
		return apierr.New(http.StatusConflict, "backup_running", "A backup is already requested or running.")
	case errors.Is(err, hostupgrade.ErrUpgradeRunning):
		return apierr.New(http.StatusConflict, "upgrade_running", "An upgrade is requested or running. It takes its own backup.")
	case errors.Is(err, hostupgrade.ErrUnavailable), errors.Is(err, hostupgrade.ErrInvalid):
		return hostBackupUnavailable()
	default:
		return err
	}
}

// hostBackupsBody is the one body of the three operations. The schedule and
// keep are the saved setting; everything else comes from hostupgrade's
// sanitized index, never from the file itself.
func (s apiServer) hostBackupsBody(ctx context.Context) (api.HostBackups, error) {
	return s.hostBackupsBodyFor(ctx, false)
}

// hostBackupsBodyFor with tolerateIndex answers an unreadable index as an
// index that was not written yet, instead of 503.
func (s apiServer) hostBackupsBodyFor(ctx context.Context, tolerateIndex bool) (api.HostBackups, error) {
	setting := backupschedule.Default()
	if s.system != nil {
		saved, err := backupschedule.Read(ctx, s.system)
		if err != nil {
			return api.HostBackups{}, err
		}
		setting = saved
	}
	body := api.HostBackups{State: api.HostBackupStateIdle, Items: []api.HostBackupItem{},
		Schedule: api.HostBackupSchedule(setting.Schedule), Keep: setting.Keep}
	// BKP-UX-3 D7: the restore-test setting, beside the schedule it defaults from.
	restoreTest, err := s.hostBackupsRestoreTestSetting(ctx, setting.Schedule)
	if err != nil {
		return api.HostBackups{}, err
	}
	body.RestoreTest = restoreTest
	if err := s.hostBackupsAlertOrganization(ctx, &body); err != nil {
		return api.HostBackups{}, err
	}
	if s.hostUpgrade == nil || !s.hostUpgrade.Available() {
		return body, nil
	}
	index, err := s.hostUpgrade.Backups()
	if err != nil {
		if errors.Is(err, hostupgrade.ErrUnavailable) {
			return body, nil
		}
		if tolerateIndex {
			body.Available = true
			return body, nil
		}
		return body, apierr.New(http.StatusServiceUnavailable, "host_backup_state_invalid", "The backup state written by the server is unavailable or invalid.")
	}
	// The host says whether its request unit is installed and enabled.
	body.Available = index.Requestable()
	body.State = api.HostBackupsState(index.State)
	if index.Directory != "" {
		body.Directory = &index.Directory
	}
	if index.Timer != "" {
		timer := api.HostBackupsTimer(index.Timer)
		body.Timer = &timer
	}
	if index.ReasonCode != "" {
		reason := api.HostBackupReasonCode(index.ReasonCode)
		body.ReasonCode = &reason
	}
	if !index.LastSuccessAt.IsZero() {
		body.LastSuccessAt = &index.LastSuccessAt
	}
	if !index.LastFailureAt.IsZero() {
		body.LastFailure = &struct {
			At         time.Time                `json:"at"`
			ReasonCode api.HostBackupReasonCode `json:"reason_code"`
		}{At: index.LastFailureAt, ReasonCode: api.HostBackupReasonCode(index.LastFailureReason)}
	}
	if !index.UpdatedAt.IsZero() {
		body.UpdatedAt = &index.UpdatedAt
	}
	if index.State != hostupgrade.BackupStateRunning && s.hostBackupJustRequested(ctx, index.UpdatedAt) {
		body.State, body.ReasonCode = api.HostBackupStateRunning, nil
	}
	if !index.LastRestoreAt.IsZero() {
		restore := struct {
			At   time.Time `json:"at"`
			Dump *string   `json:"dump,omitempty"`
		}{At: index.LastRestoreAt}
		if index.LastRestoreDump != "" {
			restore.Dump = &index.LastRestoreDump
		}
		body.LastRestore = &restore
		s.recordHostRestore(ctx, index.LastRestoreAt, index.LastRestoreDump)
	}
	for _, item := range index.Items {
		body.Items = append(body.Items, api.HostBackupItem{Name: item.Name, Kind: api.HostBackupItemKind(item.Kind),
			TakenAt: item.TakenAt, SizeBytes: item.SizeBytes, Verified: item.Verified})
	}
	applyRestoreTestRecord(&body, index.RestoreTest)
	s.applyHostBackupCloud(&body, time.Now())
	return body, nil
}

// hostBackupHandoverWindow covers the moment in which the host runner has
// taken the request file and has not yet written `state=running`.
const hostBackupHandoverWindow = 60 * time.Second

// hostBackupJustRequested keeps the promise of the 202: for a minute after a
// request, the answer stays `running` unless the host has written its index
// since and says otherwise. The request time is in Redis, so every replica
// answers the same.
func (s apiServer) hostBackupJustRequested(ctx context.Context, indexUpdatedAt time.Time) bool {
	if s.sessions == nil {
		return false
	}
	requestedAt, found, err := s.sessions.HostBackupRequestedAt(ctx)
	if err != nil || !found {
		return false
	}
	age := time.Since(requestedAt)
	if age < 0 || age > hostBackupHandoverWindow {
		return false
	}
	// The index has whole seconds. One written in the request's second or
	// later is the host's answer to it.
	return indexUpdatedAt.Before(requestedAt.Truncate(time.Second))
}

// hostRestoreRecordedKey holds the restore time the audit log already has.
const hostRestoreRecordedKey = "backup_restore_recorded"

// recordHostRestore writes the one audit row of a restore (BKP-UX-1 D14). A
// restore happens on the server with the API stopped, so the index is how the
// control plane learns of it, and the restored database cannot have recorded
// it: what the database remembers is compared with what the index says, never
// assumed. The row and the remembered time are one statement, so replicas and
// restarts write it once. A failure here must not hide the backups from the
// administrator; the next read tries again.
func (s apiServer) recordHostRestore(ctx context.Context, at time.Time, dump string) {
	if s.system == nil {
		return
	}
	restoredAt := at.UTC().Format(time.RFC3339)
	recorded, err := s.system.GetSystemSetting(ctx, hostRestoreRecordedKey)
	if err == nil && recorded == restoredAt {
		return
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		slog.Warn("host_restore_record_unreadable")
		return
	}
	if _, err := s.system.RecordBackupRestore(ctx, sqlc.RecordBackupRestoreParams{RestoredAt: restoredAt, Dump: dump}); err != nil {
		slog.Warn("host_restore_audit_failed")
	}
}
