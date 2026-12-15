package http

import (
	"context"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/dbstatus"
)

// BYODB-UX-1 D5. The database card for server administrators: what the control plane runs on and how it
// is, never a credential. Gated like the other deployment-wide settings, so an organization owner on a
// shared control plane never sees the database host.

type databaseStatusSource interface {
	Collect(context.Context) dbstatus.Status
}

func (s apiServer) GetDatabaseStatus(ctx context.Context, _ api.GetDatabaseStatusRequestObject) (api.GetDatabaseStatusResponseObject, error) {
	if _, err := requireCPAdmin(ctx); err != nil {
		return nil, err
	}
	if s.databaseStatus == nil {
		return nil, apierr.New(503, "database_status_unavailable", "Database status is unavailable on this server.")
	}
	st := s.databaseStatus.Collect(ctx)
	body := api.DatabaseStatus{
		Mode:             api.DatabaseStatusMode("bundled"),
		Host:             st.Host,
		Database:         st.Database,
		Reachable:        st.Reachable,
		TlsVerified:      st.TLSVerified,
		Pooling:          api.DatabaseStatusPoolingUnknown,
		SchedulerState:   api.DatabaseStatusSchedulerStateStarting,
		SchedulerElected: st.SchedulerElected,
		PoolMax:          st.PoolMax,
		ConnectionsInUse: st.ConnectionsInUse,
		ConnectionsOpen:  st.ConnectionsOpen,
		CheckedAt:        st.CheckedAt,
	}
	if st.Mode == "external" {
		body.Mode = api.DatabaseStatusMode("external")
	}
	if st.Port != "" {
		port := st.Port
		body.Port = &port
	}
	if st.Reachable && st.ServerVersion != "" {
		version := st.ServerVersion
		body.ServerVersion = &version
	}
	switch p := api.DatabaseStatusPooling(st.Pooling); p {
	case api.DatabaseStatusPoolingDirectOrSession, api.DatabaseStatusPoolingTransaction:
		body.Pooling = p
	}
	switch v := api.DatabaseStatusSchedulerState(st.SchedulerState); v {
	case api.DatabaseStatusSchedulerStateLeading, api.DatabaseStatusSchedulerStateFollowing,
		api.DatabaseStatusSchedulerStatePausedTransactionPooling, api.DatabaseStatusSchedulerStateDatabaseUnavailable:
		body.SchedulerState = v
	}
	return api.GetDatabaseStatus200JSONResponse{Body: body, Headers: api.GetDatabaseStatus200ResponseHeaders{
		XRequestId: middleware.GetReqID(ctx), CacheControl: "no-store"}}, nil
}
