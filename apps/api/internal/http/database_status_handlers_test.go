package http

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/dbstatus"
)

type databaseStatusStub struct {
	calls  int
	status dbstatus.Status
}

func (s *databaseStatusStub) Collect(context.Context) dbstatus.Status {
	s.calls++
	return s.status
}

// BYODB-UX-1 D5: only a verified server administrator reads the database status; an organization owner
// on a shared control plane never sees the database host.
func TestDatabaseStatusRequiresVerifiedServerAdministrator(t *testing.T) {
	for _, p := range []*authctx.Principal{nil,
		{UserID: uuid.New(), EmailVerified: true, Roles: map[uuid.UUID]string{uuid.New(): "owner"}},
		{UserID: uuid.New(), CPAdmin: true},
		{UserID: uuid.New(), CPAdmin: true, EmailVerified: true, MustChangePassword: true}} {
		ctx := context.Background()
		if p != nil {
			ctx = authctx.WithPrincipal(ctx, p)
		}
		stub := &databaseStatusStub{}
		if _, err := (apiServer{databaseStatus: stub}).GetDatabaseStatus(ctx, api.GetDatabaseStatusRequestObject{}); err == nil {
			t.Fatal("read permission bypass")
		}
		if stub.calls != 0 {
			t.Fatal("unauthorized status read")
		}
	}
}

func TestDatabaseStatusBody(t *testing.T) {
	p := &authctx.Principal{UserID: uuid.New(), Email: "admin@example.test", EmailVerified: true, CPAdmin: true}
	ctx := authctx.WithPrincipal(context.Background(), p)
	stub := &databaseStatusStub{status: dbstatus.Status{Mode: "external", Host: "db.internal", Port: "5432", Database: "controlplane",
		Reachable: true, ServerVersion: "17.2", TLSVerified: true, Pooling: "transaction", SchedulerState: "paused_transaction_pooling",
		PoolMax: 16, ConnectionsInUse: 3, ConnectionsOpen: 5, CheckedAt: time.Now()}}
	resp, err := (apiServer{databaseStatus: stub}).GetDatabaseStatus(ctx, api.GetDatabaseStatusRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	ok := resp.(api.GetDatabaseStatus200JSONResponse)
	body := ok.Body
	if body.Mode != "external" || body.Host != "db.internal" || body.Port == nil || *body.Port != "5432" ||
		body.Pooling != api.DatabaseStatusPoolingTransaction || body.SchedulerState != api.DatabaseStatusSchedulerStatePausedTransactionPooling ||
		!body.TlsVerified || body.ServerVersion == nil || body.PoolMax != 16 || body.ConnectionsInUse != 3 || ok.Headers.CacheControl != "no-store" {
		t.Fatalf("%+v", body)
	}
	raw, _ := json.Marshal(body)
	for _, forbidden := range []string{"user", "password", "secret"} {
		if strings.Contains(strings.ToLower(string(raw)), forbidden) {
			t.Fatalf("%s in %s", forbidden, raw)
		}
	}
	// Unreachable: no version, and unknown values stay inside the enums.
	stub.status = dbstatus.Status{Mode: "bundled", Host: "postgres", Database: "tunnex", Pooling: "unknown", SchedulerState: "weird"}
	resp, err = (apiServer{databaseStatus: stub}).GetDatabaseStatus(ctx, api.GetDatabaseStatusRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	body = resp.(api.GetDatabaseStatus200JSONResponse).Body
	if body.Reachable || body.ServerVersion != nil || body.Port != nil || body.SchedulerState != api.DatabaseStatusSchedulerStateStarting || body.Pooling != api.DatabaseStatusPoolingUnknown {
		t.Fatalf("%+v", body)
	}
	if _, err := (apiServer{}).GetDatabaseStatus(ctx, api.GetDatabaseStatusRequestObject{}); err == nil {
		t.Fatal("unwired status answered")
	}
}
