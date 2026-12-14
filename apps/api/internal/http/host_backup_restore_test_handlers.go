package http

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/alerts"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/backupschedule"
	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
)

// BKP-UX-3 D5, D7. The restore-test setting and the last test the host
// recorded. The console cannot start a test (D8): the setting is read by the
// server's daily run, and `./upgrade.sh --restore-test` runs one by hand.

// UpdateHostBackupRestoreTest saves how often the server proves its newest
// backup restores. Nothing here reaches the host.
func (s apiServer) UpdateHostBackupRestoreTest(ctx context.Context, req api.UpdateHostBackupRestoreTestRequestObject) (api.UpdateHostBackupRestoreTestResponseObject, error) {
	p, err := requireCPAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || !backupschedule.ValidRestoreTest(string(req.Body.RestoreTest)) {
		return nil, apierr.BadRequest("invalid_request", "restore_test must be off, weekly or monthly")
	}
	if s.hostUpgrade == nil || !s.hostUpgrade.Available() {
		return nil, hostBackupUnavailable()
	}
	if s.system == nil {
		return nil, apierr.New(http.StatusInternalServerError, "settings_unavailable", "deployment settings are unavailable")
	}
	effective, err := backupschedule.ReadRestoreTest(ctx, s.system)
	if err != nil {
		return nil, err
	}
	if _, err := s.system.SetBackupRestoreTest(ctx, sqlc.SetBackupRestoreTestParams{
		Effective: effective, Value: string(req.Body.RestoreTest), ActorUserID: p.UserID,
	}); err != nil {
		return nil, err
	}
	body, err := s.hostBackupsBodyFor(ctx, true)
	if err != nil {
		return nil, err
	}
	return api.UpdateHostBackupRestoreTest200JSONResponse{Body: body, Headers: api.UpdateHostBackupRestoreTest200ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}

// hostBackupsRestoreTestSetting is the effective setting for the body.
func (s apiServer) hostBackupsRestoreTestSetting(ctx context.Context, schedule string) (api.HostBackupRestoreTest, error) {
	if s.system == nil {
		return api.HostBackupRestoreTest(backupschedule.DefaultRestoreTest(schedule)), nil
	}
	value, err := backupschedule.ReadRestoreTest(ctx, s.system)
	if err != nil {
		return "", err
	}
	return api.HostBackupRestoreTest(value), nil
}

// applyRestoreTestRecord copies hostupgrade's sanitized record into the body.
func applyRestoreTestRecord(body *api.HostBackups, rt hostupgrade.RestoreTestRecord) {
	if !rt.At.IsZero() && rt.Result != "" {
		record := api.HostRestoreTestRecord{At: rt.At, Result: api.HostRestoreTestRecordResult(rt.Result)}
		if rt.Reason != "" {
			reason := api.HostRestoreTestReasonCode(rt.Reason)
			record.ReasonCode = &reason
		}
		if rt.Dump != "" {
			dump := rt.Dump
			record.Dump = &dump
		}
		if rt.HasSeconds {
			seconds := rt.Seconds
			record.DurationSeconds = &seconds
		}
		body.LastRestoreTest = &record
	}
	if !rt.SkippedAt.IsZero() && rt.SkipReason != "" {
		body.LastRestoreTestSkip = &api.HostRestoreTestSkip{At: rt.SkippedAt, ReasonCode: api.HostRestoreTestSkipReasonCode(rt.SkipReason)}
	}
}

// UpdateHostBackupAlertOrganization chooses the one organization that receives
// backup alerts (BKP-UX-3 D9). Only one the caller is an owner or admin of.
func (s apiServer) UpdateHostBackupAlertOrganization(ctx context.Context, req api.UpdateHostBackupAlertOrganizationRequestObject) (api.UpdateHostBackupAlertOrganizationResponseObject, error) {
	p, err := requireCPAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if req.Body == nil || req.Body.OrganizationId == uuid.Nil {
		return nil, apierr.BadRequest("invalid_request", "organization_id is required")
	}
	if s.hostUpgrade == nil || !s.hostUpgrade.Available() {
		return nil, hostBackupUnavailable()
	}
	if s.system == nil {
		return nil, apierr.New(http.StatusInternalServerError, "settings_unavailable", "deployment settings are unavailable")
	}
	orgID := req.Body.OrganizationId
	if _, err := s.system.GetOrganizationByID(ctx, orgID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, apierr.BadRequest("invalid_request", "That organization does not exist.")
		}
		return nil, err
	}
	if role, ok := p.RoleIn(orgID); !ok || (role != "owner" && role != "admin") {
		return nil, apierr.New(http.StatusForbidden, "alert_organization_not_allowed", "Choose an organization in which you are an owner or administrator.")
	}
	current, _, found, err := alerts.BackupAlertOrganization(ctx, s.system)
	if err != nil {
		return nil, err
	}
	effective := ""
	if found {
		effective = current.String()
	}
	if _, err := s.system.SetBackupAlertOrganization(ctx, sqlc.SetBackupAlertOrganizationParams{
		Effective: effective, OrganizationID: orgID, ActorUserID: p.UserID,
	}); err != nil {
		return nil, err
	}
	body, err := s.hostBackupsBodyFor(ctx, true)
	if err != nil {
		return nil, err
	}
	return api.UpdateHostBackupAlertOrganization200JSONResponse{Body: body, Headers: api.UpdateHostBackupAlertOrganization200ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}

// hostBackupsAlertOrganization adds the receiving organization to the body.
func (s apiServer) hostBackupsAlertOrganization(ctx context.Context, body *api.HostBackups) error {
	if s.system == nil {
		return nil
	}
	id, name, ok, err := alerts.BackupAlertOrganization(ctx, s.system)
	if err != nil || !ok {
		return err
	}
	body.AlertOrganization = &api.HostBackupAlertOrganization{Id: id, Name: name}
	return nil
}
