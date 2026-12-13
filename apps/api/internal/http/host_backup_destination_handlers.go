package http

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/backupcloud"
)

// BKP-UX-2 D3/D4. Where verified backups are copied in cloud object storage.
// Deployment administrators only, from a human browser session (the recording
// archive's rule). Secrets are write-only; no response, log line, audit row or
// error carries one.

func (s apiServer) backupDestinationPrincipal(ctx context.Context, what string) (*authctx.Principal, error) {
	p, err := requireCPAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if err := requireHumanSession(p, what); err != nil {
		return nil, err
	}
	if s.backupCloud == nil {
		return nil, apierr.New(http.StatusServiceUnavailable, "backup_destination_unavailable", "Cloud copies cannot be set up on this server.")
	}
	return p, nil
}

func (s apiServer) GetHostBackupDestination(ctx context.Context, _ api.GetHostBackupDestinationRequestObject) (api.GetHostBackupDestinationResponseObject, error) {
	if _, err := s.backupDestinationPrincipal(ctx, "Reading the cloud copy settings"); err != nil {
		return nil, err
	}
	d, have, err := s.backupCloud.Load(ctx)
	if err != nil {
		return nil, backupDestinationError(err)
	}
	return api.GetHostBackupDestination200JSONResponse{Body: backupDestinationView(d, have),
		Headers: api.GetHostBackupDestination200ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}

func (s apiServer) UpdateHostBackupDestination(ctx context.Context, req api.UpdateHostBackupDestinationRequestObject) (api.UpdateHostBackupDestinationResponseObject, error) {
	p, err := s.backupDestinationPrincipal(ctx, "Changing the cloud copy settings")
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	d, have, err := s.backupCloud.Save(ctx, p.UserID, backupDestinationInput(*req.Body))
	if err != nil {
		return nil, backupDestinationError(err)
	}
	return api.UpdateHostBackupDestination200JSONResponse{Body: backupDestinationView(d, have),
		Headers: api.UpdateHostBackupDestination200ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}

func (s apiServer) TestHostBackupDestination(ctx context.Context, req api.TestHostBackupDestinationRequestObject) (api.TestHostBackupDestinationResponseObject, error) {
	p, err := s.backupDestinationPrincipal(ctx, "Testing the cloud copy destination")
	if err != nil {
		return nil, err
	}
	if req.Body == nil {
		return nil, apierr.BadRequest("invalid_request", "request body is required")
	}
	if req.Body.Provider == api.HostBackupProviderNone {
		return nil, apierr.BadRequest("invalid_backup_destination", "Choose a provider and fill in the destination to test it.")
	}
	// A test sends requests to an address an administrator typed: six a
	// minute for the deployment (BKP-UX-2 F8). A budget that cannot be checked refuses.
	if s.sessions == nil {
		return nil, apierr.New(http.StatusServiceUnavailable, "backup_destination_unavailable", "The connection test cannot be run now. Try again in a minute.")
	}
	allowed, wait, err := s.sessions.BackupDestinationTestAllowed(ctx)
	if err != nil {
		return nil, apierr.New(http.StatusServiceUnavailable, "backup_destination_unavailable", "The connection test cannot be run now. Try again in a minute.")
	}
	if !allowed {
		limited := apierr.New(http.StatusTooManyRequests, "rate_limited", "Six connection tests a minute are allowed. Wait a moment and test again.")
		limited.RetryAfter = int((wait + time.Second - 1) / time.Second)
		return nil, limited
	}
	res, err := s.backupCloud.Test(ctx, p.UserID, backupDestinationInput(*req.Body))
	if err != nil {
		return nil, backupDestinationError(err)
	}
	return api.TestHostBackupDestination200JSONResponse{Body: api.HostBackupDestinationTestResult{Ok: true, CanDelete: res.CanDelete},
		Headers: api.TestHostBackupDestination200ResponseHeaders{XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}

func backupDestinationInput(in api.HostBackupDestinationInput) backupcloud.Input {
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	num := func(p *int) int {
		if p == nil {
			return 0
		}
		return *p
	}
	return backupcloud.Input{Provider: string(in.Provider), Endpoint: str(in.Endpoint), Bucket: str(in.Bucket), Region: str(in.Region),
		Prefix: str(in.Prefix), AccessKeyID: str(in.AccessKeyId), SecretAccessKey: in.SecretAccessKey, AccountName: str(in.AccountName),
		AccountKey: in.AccountKey, LockDays: num(in.LockDays), KeepInCloud: num(in.KeepInCloud)}
}

// backupDestinationView picks the fields that may leave the server. A secret
// is never one of them.
func backupDestinationView(d backupcloud.Destination, have bool) api.HostBackupDestination {
	if !have {
		return api.HostBackupDestination{Configured: false, Provider: api.HostBackupProviderNone}
	}
	opt := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	return api.HostBackupDestination{Configured: true, Provider: api.HostBackupDestinationProvider(d.Provider), Endpoint: opt(d.Endpoint),
		Bucket: opt(d.Bucket), Region: opt(d.Region), Prefix: opt(d.Prefix), AccessKeyId: opt(d.AccessKeyID), AccountName: opt(d.AccountName),
		CredentialsConfigured: d.CredentialsConfigured(), LockDays: d.LockDays, KeepInCloud: d.KeepInCloud}
}

func backupDestinationError(err error) error {
	var field *backupcloud.FieldError
	switch {
	case errors.As(err, &field):
		return apierr.BadRequest("invalid_backup_destination", field.Message)
	case errors.Is(err, backupcloud.ErrUnreadable):
		return apierr.New(http.StatusServiceUnavailable, "backup_destination_unreadable", "The saved cloud copy destination cannot be opened with this server's master key. Enter the destination again and save it.")
	}
	switch backupcloud.ReasonCode(err) {
	case backupcloud.ReasonLockUnavailable:
		return apierr.New(http.StatusServiceUnavailable, "backup_destination_lock_unavailable", "The storage did not accept a locked test copy. Turn on Object Lock for the S3 bucket (or version-level immutability for the Azure container) and allow s3:PutObjectRetention, or set lock days to 0. A one-day locked test object may stay under .tunnex-probe-locked-.")
	case backupcloud.ReasonMultipartDenied:
		return apierr.New(http.StatusServiceUnavailable, "backup_destination_multipart_denied", "The storage refused a multipart upload, which copies larger than 16 MiB need. Allow it (s3:AbortMultipartUpload with s3:PutObject; storage.multipartUploads.create and .abort on Google Cloud Storage), then test again.")
	case backupcloud.ReasonDenied:
		return apierr.New(http.StatusServiceUnavailable, "backup_destination_denied", "The storage service refused these credentials. Check the access key and its permissions (write, read and list on the bucket and prefix), then test again.")
	case backupcloud.ReasonNotFound:
		return apierr.New(http.StatusServiceUnavailable, "backup_destination_not_found", "The storage service has no such bucket or container. Check its name and the endpoint, then test again.")
	case backupcloud.ReasonUnreachable, backupcloud.ReasonIntegrity, backupcloud.ReasonFailed, backupcloud.ReasonTooLarge:
		if errors.Is(err, context.Canceled) {
			return err
		}
		return apierr.New(http.StatusServiceUnavailable, "backup_destination_unreachable", "The storage service did not accept a test object, or could not be reached from this server. Check the endpoint, the region and this server's outbound network, then test again.")
	}
	slog.Warn("backup_destination_operation_failed")
	return err
}

// applyHostBackupCloud adds the host's cloud copy state to the backups body
// (BKP-UX-2 D12), only when the host reported it. An unreadable cloud state
// leaves the backups body as it is.
func (s apiServer) applyHostBackupCloud(body *api.HostBackups, now time.Time) {
	if s.hostUpgrade == nil {
		return
	}
	cloud, err := s.hostUpgrade.BackupCloud()
	if err != nil || cloud == nil {
		return
	}
	c := cloud.At(now)
	view := &api.HostBackupCloud{State: api.HostBackupCloudState(c.State)}
	if !c.UpdatedAt.IsZero() {
		view.UpdatedAt = &c.UpdatedAt
	}
	if !c.LastSuccessAt.IsZero() {
		view.LastSuccessAt = &c.LastSuccessAt
	}
	if !c.LastFailureAt.IsZero() {
		view.LastFailure = &struct {
			At         time.Time                     `json:"at"`
			ReasonCode api.HostBackupCloudReasonCode `json:"reason_code"`
		}{At: c.LastFailureAt, ReasonCode: api.HostBackupCloudReasonCode(c.LastFailureReason)}
	}
	body.Cloud = view
	for i := range body.Items {
		if at, ok := c.Items[body.Items[i].Name]; ok {
			body.Items[i].Cloud = &struct {
				UploadedAt time.Time `json:"uploaded_at"`
			}{UploadedAt: at}
		}
	}
}
