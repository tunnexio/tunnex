package http

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/backupschedule"
	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
)

type hostBackupFixture struct {
	server   apiServer
	requests string
	status   string
	audited  *[]uuid.UUID
	redis    *miniredis.Miniredis
}

func newHostBackupFixture(t *testing.T) hostBackupFixture {
	t.Helper()
	root := t.TempDir()
	requests, status := filepath.Join(root, "requests"), filepath.Join(root, "status")
	for _, dir := range []string{requests, status} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	audited := &[]uuid.UUID{}
	svc := hostupgrade.New(filepath.Join(requests, "request"), filepath.Join(status, "status"),
		func(context.Context, uuid.UUID, uuid.UUID, hostupgrade.Target) error { return nil }).
		WithBackupAudit(func(_ context.Context, actor, _ uuid.UUID) error {
			*audited = append(*audited, actor)
			return nil
		})
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return hostBackupFixture{server: apiServer{hostUpgrade: svc, sessions: session.NewWithClient(rdb, time.Hour, 24*time.Hour)},
		requests: requests, status: status, audited: audited, redis: mr}
}

func (f hostBackupFixture) writeIndex(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.status, "backups"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f hostBackupFixture) noRequest(t *testing.T) {
	t.Helper()
	if left, _ := filepath.Glob(filepath.Join(f.requests, "backup-request*")); len(left) != 0 || len(*f.audited) != 0 {
		t.Fatalf("a refused backup wrote or audited a request: %v, %d", left, len(*f.audited))
	}
}

func hostBackupAdmin() context.Context {
	return authctx.WithPrincipal(context.Background(), &authctx.Principal{UserID: uuid.New(), SessionID: "s", EmailVerified: true, CPAdmin: true})
}

func hostBackupRefusal(t *testing.T, err error, status int, code string) *apierr.Error {
	t.Helper()
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Status != status || ae.Code != code {
		t.Fatalf("refusal = %v, want %d %s", err, status, code)
	}
	return ae
}

const hostBackupIndex = `dir=/opt/tunnex/backups
timer=on
schedule=monthly
keep=30
state=failed
reason_code=disk_space_low
updated_at=2026-12-13T10:00:00Z
last_success_at=2026-12-12T10:00:00Z
last_failure_at=2026-12-13T10:00:00Z
last_failure_reason=disk_space_low
last_restore_at=2026-12-10T08:00:00Z
last_restore_dump=tunnex-20261209T100000Z-manual.dump
item=tunnex-20261212T100000Z-scheduled.dump|scheduled|2026-12-12T10:00:00Z|18234511|verified
item=tunnex-20261211T090000Z-12345678-1234-1234-1234-123456789abc.dump|pre_upgrade|2026-12-11T09:00:00Z|17000000|verified
`

// BKP-UX-1 D11: backups are a deployment matter. An organization owner, an
// unverified administrator and an anonymous caller get nothing.
func TestHostBackupsRequireDeploymentAdmin(t *testing.T) {
	f := newHostBackupFixture(t)
	f.writeIndex(t, hostBackupIndex)
	for name, ctx := range map[string]context.Context{
		"anonymous":  context.Background(),
		"org owner":  authctx.WithPrincipal(context.Background(), &authctx.Principal{UserID: uuid.New(), SessionID: "s", EmailVerified: true, Roles: map[uuid.UUID]string{uuid.New(): "owner"}}),
		"unverified": authctx.WithPrincipal(context.Background(), &authctx.Principal{UserID: uuid.New(), SessionID: "s", CPAdmin: true}),
	} {
		if _, err := f.server.GetHostBackups(ctx, api.GetHostBackupsRequestObject{}); err == nil {
			t.Fatalf("%s read the backups", name)
		}
		if _, err := f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{}); err == nil {
			t.Fatalf("%s requested a backup", name)
		}
		if _, err := f.server.UpdateHostBackupSchedule(ctx, api.UpdateHostBackupScheduleRequestObject{Body: &api.HostBackupScheduleInput{Schedule: api.HostBackupScheduleOff, Keep: 1}}); err == nil {
			t.Fatalf("%s changed the backup schedule", name)
		}
	}
	// Asking for a backup is a person's act in the console: tokens are refused.
	for _, p := range []*authctx.Principal{
		{UserID: uuid.New(), EmailVerified: true, CPAdmin: true},
		{UserID: uuid.New(), SessionID: "s", EmailVerified: true, CPAdmin: true, AuthMethod: authctx.AuthBearer},
	} {
		_, err := f.server.RequestHostBackup(authctx.WithPrincipal(context.Background(), p), api.RequestHostBackupRequestObject{})
		hostBackupRefusal(t, err, 403, "human_session_required")
	}
	f.noRequest(t)
}

func TestGetHostBackupsBody(t *testing.T) {
	f := newHostBackupFixture(t)
	f.writeIndex(t, hostBackupIndex)
	got, err := f.server.GetHostBackups(hostBackupAdmin(), api.GetHostBackupsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	response := got.(api.GetHostBackups200JSONResponse)
	if response.Headers.CacheControl != "no-store" {
		t.Fatalf("Cache-Control = %q", response.Headers.CacheControl)
	}
	raw, err := json.Marshal(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"available":true,"directory":"/opt/tunnex/backups","items":[` +
		`{"kind":"scheduled","name":"tunnex-20261212T100000Z-scheduled.dump","size_bytes":18234511,"taken_at":"2026-12-12T10:00:00Z","verified":true},` +
		`{"kind":"pre_upgrade","name":"tunnex-20261211T090000Z-12345678-1234-1234-1234-123456789abc.dump","size_bytes":17000000,"taken_at":"2026-12-11T09:00:00Z","verified":true}],` +
		`"keep":7,"last_failure":{"at":"2026-12-13T10:00:00Z","reason_code":"disk_space_low"},` +
		`"last_restore":{"at":"2026-12-10T08:00:00Z","dump":"tunnex-20261209T100000Z-manual.dump"},"last_success_at":"2026-12-12T10:00:00Z",` +
		`"reason_code":"disk_space_low","restore_test":"weekly","schedule":"daily","state":"failed","timer":"on","updated_at":"2026-12-13T10:00:00Z"}`
	if string(raw) != want {
		t.Fatalf("body =\n%s\nwant\n%s", raw, want)
	}
}

func TestGetHostBackupsWithoutBridgeOrIndex(t *testing.T) {
	for name, server := range map[string]apiServer{
		"no service": {},
		"no paths":   {hostUpgrade: hostupgrade.New("", "", nil)},
	} {
		got, err := server.GetHostBackups(hostBackupAdmin(), api.GetHostBackupsRequestObject{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		raw, _ := json.Marshal(got.(api.GetHostBackups200JSONResponse).Body)
		if string(raw) != `{"available":false,"items":[],"keep":7,"restore_test":"weekly","schedule":"daily","state":"idle"}` {
			t.Fatalf("%s body = %s", name, raw)
		}
		_, err = server.RequestHostBackup(hostBackupAdmin(), api.RequestHostBackupRequestObject{})
		hostBackupRefusal(t, err, 503, "host_backup_unavailable")
	}
	f := newHostBackupFixture(t)
	got, err := f.server.GetHostBackups(hostBackupAdmin(), api.GetHostBackupsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(got.(api.GetHostBackups200JSONResponse).Body)
	if string(raw) != `{"available":true,"items":[],"keep":7,"restore_test":"weekly","schedule":"daily","state":"idle"}` {
		t.Fatalf("missing index body = %s", raw)
	}
}

func TestGetHostBackupsNeverEchoesABrokenIndex(t *testing.T) {
	f := newHostBackupFixture(t)
	f.writeIndex(t, strings.Repeat("item=SECRET-CONTENT\n", 2000))
	_, err := f.server.GetHostBackups(hostBackupAdmin(), api.GetHostBackupsRequestObject{})
	ae := hostBackupRefusal(t, err, 503, "host_backup_state_invalid")
	if strings.Contains(ae.Message, "SECRET") || strings.Contains(ae.Message, f.status) {
		t.Fatalf("refusal leaked host content: %s", ae.Message)
	}
	_, err = f.server.RequestHostBackup(hostBackupAdmin(), api.RequestHostBackupRequestObject{})
	hostBackupRefusal(t, err, 503, "host_backup_unavailable")
	f.noRequest(t)
}

func TestRequestHostBackup(t *testing.T) {
	f := newHostBackupFixture(t)
	f.writeIndex(t, hostBackupIndex)
	admin := &authctx.Principal{UserID: uuid.New(), SessionID: "s", EmailVerified: true, CPAdmin: true}
	ctx := authctx.WithPrincipal(context.Background(), admin)
	got, err := f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	response := got.(api.RequestHostBackup202JSONResponse)
	// The same body as the GET, now running; the old failure is no longer the state.
	if response.Body.State != api.HostBackupStateRunning || response.Body.ReasonCode != nil || !response.Body.Available ||
		len(response.Body.Items) != 2 || response.Body.LastFailure == nil || response.Headers.CacheControl != "no-store" {
		t.Fatalf("202 body = %+v", response.Body)
	}
	body, err := os.ReadFile(filepath.Join(f.requests, "backup-request"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "request_id=") || lines[1] != "requested_by="+admin.UserID.String() || !strings.HasPrefix(lines[2], "created_at=") {
		t.Fatalf("request file = %q", body)
	}
	if _, err := uuid.Parse(strings.TrimPrefix(lines[0], "request_id=")); err != nil {
		t.Fatalf("request id: %v", err)
	}
	if len(*f.audited) != 1 || (*f.audited)[0] != admin.UserID {
		t.Fatalf("audit = %v", *f.audited)
	}
	// While it is pending, a second request is a conflict, not a rate limit.
	_, err = f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{})
	hostBackupRefusal(t, err, 409, "backup_running")

	// The runner finished and removed the request: the next one inside ten
	// minutes is refused for the whole deployment, whoever asks.
	if err := os.Remove(filepath.Join(f.requests, "backup-request")); err != nil {
		t.Fatal(err)
	}
	_, err = f.server.RequestHostBackup(hostBackupAdmin(), api.RequestHostBackupRequestObject{})
	ae := hostBackupRefusal(t, err, 429, "rate_limited")
	if ae.RetryAfter <= 0 || ae.RetryAfter > 600 {
		t.Fatalf("Retry-After = %d", ae.RetryAfter)
	}
	if len(*f.audited) != 1 {
		t.Fatal("a rate-limited request was audited")
	}
	f.redis.FastForward(10*time.Minute + time.Second)
	if _, err = f.server.RequestHostBackup(hostBackupAdmin(), api.RequestHostBackupRequestObject{}); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestRequestHostBackupConflictsDoNotSpendTheBudget(t *testing.T) {
	f := newHostBackupFixture(t)
	ctx := hostBackupAdmin()
	f.writeIndex(t, "state=running\n")
	_, err := f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{})
	hostBackupRefusal(t, err, 409, "backup_running")

	f.writeIndex(t, "state=idle\n")
	upgrade := "request_id=12345678-1234-1234-1234-123456789abc\nstate=pulling\ntarget_source_sha=" + strings.Repeat("a", 40) +
		"\ntarget_version=v9\nbackup_dump=\nbackup_manifest=\nreason_code=\nupdated_at=2026-12-13T10:00:00Z\n"
	if err := os.WriteFile(filepath.Join(f.status, "status"), []byte(upgrade), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{})
	hostBackupRefusal(t, err, 409, "upgrade_running")

	if err := os.Remove(filepath.Join(f.status, "status")); err != nil {
		t.Fatal(err)
	}
	f.noRequest(t)

	// The timer says whether scheduled backups run, not whether one can be asked for.
	f.writeIndex(t, "timer=unavailable\n")
	if _, err = f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{}); err != nil {
		t.Fatalf("the refusals spent the budget: %v", err)
	}
}

// A budget that cannot be checked refuses, and a request that never reached the
// host gives the budget back.
func TestRequestHostBackupBudgetFailures(t *testing.T) {
	f := newHostBackupFixture(t)
	noStore := f.server
	noStore.sessions = nil
	_, err := noStore.RequestHostBackup(hostBackupAdmin(), api.RequestHostBackupRequestObject{})
	hostBackupRefusal(t, err, 503, "host_backup_unavailable")
	f.noRequest(t)

	failing := f.server
	failing.hostUpgrade = hostupgrade.New(filepath.Join(f.requests, "request"), filepath.Join(f.status, "status"), nil).
		WithBackupAudit(func(context.Context, uuid.UUID, uuid.UUID) error { return errors.New("database unavailable") })
	if _, err = failing.RequestHostBackup(hostBackupAdmin(), api.RequestHostBackupRequestObject{}); err == nil {
		t.Fatal("a backup was requested without its audit record")
	}
	f.noRequest(t)
	if _, err = f.server.RequestHostBackup(hostBackupAdmin(), api.RequestHostBackupRequestObject{}); err != nil {
		t.Fatalf("the failed request kept the budget: %v", err)
	}

	f.redis.Close()
	if err := os.Remove(filepath.Join(f.requests, "backup-request")); err != nil {
		t.Fatal(err)
	}
	_, err = f.server.RequestHostBackup(hostBackupAdmin(), api.RequestHostBackupRequestObject{})
	hostBackupRefusal(t, err, 503, "host_backup_unavailable")
}

// BKP-UX-1 D9: the index repeats the schedule its last run read. The API
// reports the saved setting, never that copy.
func TestGetHostBackupsScheduleIsTheSettingNotTheIndex(t *testing.T) {
	f := newHostBackupFixture(t)
	f.writeIndex(t, "timer=off\nschedule=monthly\nkeep=30\n")
	got, err := f.server.GetHostBackups(hostBackupAdmin(), api.GetHostBackupsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	body := got.(api.GetHostBackups200JSONResponse).Body
	if body.Schedule != api.HostBackupScheduleDaily || body.Keep != 7 || body.Timer == nil || *body.Timer != api.HostBackupTimerOff {
		t.Fatalf("body = %+v", body)
	}
}

func TestUpdateHostBackupScheduleValidates(t *testing.T) {
	f := newHostBackupFixture(t)
	put := func(server apiServer, body *api.HostBackupScheduleInput) error {
		_, err := server.UpdateHostBackupSchedule(hostBackupAdmin(), api.UpdateHostBackupScheduleRequestObject{Body: body})
		return err
	}
	for _, bad := range []*api.HostBackupScheduleInput{
		nil, {Schedule: "hourly", Keep: 7}, {Schedule: "", Keep: 7}, {Schedule: "unavailable", Keep: 7},
		{Schedule: api.HostBackupScheduleDaily, Keep: 0}, {Schedule: api.HostBackupScheduleDaily, Keep: 91}, {Schedule: api.HostBackupScheduleDaily, Keep: -3},
	} {
		hostBackupRefusal(t, put(f.server, bad), 400, "invalid_request")
	}
	// No host bridge (Kubernetes): nothing would run the schedule.
	hostBackupRefusal(t, put(apiServer{}, &api.HostBackupScheduleInput{Schedule: api.HostBackupScheduleWeekly, Keep: 4}), 503, "host_backup_unavailable")
}

// The setting is stored for the deployment, read back by the GET, and each
// change is one deployment audit row with the previous and the new value.
func TestUpdateHostBackupScheduleSavesAndAudits(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	bridge := newHostBackupFixture(t)
	bridge.writeIndex(t, hostBackupIndex)
	server := f.server
	server.hostUpgrade = bridge.server.hostUpgrade
	put := func(u sqlc.User, schedule api.HostBackupSchedule, keep int) (api.HostBackups, error) {
		got, err := server.UpdateHostBackupSchedule(f.as(t, u), api.UpdateHostBackupScheduleRequestObject{Body: &api.HostBackupScheduleInput{Schedule: schedule, Keep: keep}})
		if err != nil {
			return api.HostBackups{}, err
		}
		return got.(api.UpdateHostBackupSchedule200JSONResponse).Body, nil
	}
	stored := func() int {
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM system_settings WHERE key='backup_schedule'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	audits := func() []map[string]any {
		rows, err := f.pool.Query(f.ctx, `SELECT org_id IS NULL, actor_user_id, target_type, target_id, metadata FROM audit_logs
			WHERE action='control_plane.backup_schedule_updated' ORDER BY created_at, id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []map[string]any
		for rows.Next() {
			var deployment bool
			var actor uuid.UUID
			var targetType, targetID string
			var raw []byte
			if err := rows.Scan(&deployment, &actor, &targetType, &targetID, &raw); err != nil {
				t.Fatal(err)
			}
			m := map[string]any{}
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			if !deployment || targetType != "control_plane_backup" || targetID != "deployment" {
				t.Fatalf("audit row scope: %v %s %s", deployment, targetType, targetID)
			}
			m["actor"] = actor
			out = append(out, m)
		}
		return out
	}

	for name, u := range map[string]sqlc.User{"owner": f.ownerA, "admin": f.adminA, "member": f.memberA} {
		if _, err := put(u, api.HostBackupScheduleOff, 1); mfaHandlerErrorCode(err) != "cp_admin_required" {
			t.Fatalf("%s changed the deployment's backup schedule: %v", name, err)
		}
	}
	operator := f.cpAdmin(t, f.ownerA)
	if _, err := put(operator, "hourly", 7); mfaHandlerErrorCode(err) != "invalid_request" {
		t.Fatalf("invalid schedule: %v", err)
	}
	if stored() != 0 || len(audits()) != 0 {
		t.Fatal("a refused change was stored or audited")
	}

	// An install that never saved the setting reads as daily/7, and saving
	// daily/7 changes nothing worth an audit row.
	got, err := server.GetHostBackups(f.as(t, operator), api.GetHostBackupsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	if b := got.(api.GetHostBackups200JSONResponse).Body; b.Schedule != api.HostBackupScheduleDaily || b.Keep != 7 {
		t.Fatalf("default = %s/%d", b.Schedule, b.Keep)
	}
	if _, err := put(operator, api.HostBackupScheduleDaily, 7); err != nil {
		t.Fatal(err)
	}
	if len(audits()) != 0 {
		t.Fatal("saving the default was audited as a change")
	}

	body, err := put(operator, api.HostBackupScheduleWeekly, 12)
	if err != nil {
		t.Fatal(err)
	}
	// The PUT answers with the GET's body: the new setting beside the host's index.
	if body.Schedule != api.HostBackupScheduleWeekly || body.Keep != 12 || !body.Available || len(body.Items) != 2 || body.Timer == nil || *body.Timer != api.HostBackupTimerOn {
		t.Fatalf("PUT body = %+v", body)
	}
	if _, err := put(operator, api.HostBackupScheduleWeekly, 12); err != nil {
		t.Fatal(err)
	}
	if _, err := put(operator, api.HostBackupScheduleOff, 90); err != nil {
		t.Fatal(err)
	}
	got, err = server.GetHostBackups(f.as(t, operator), api.GetHostBackupsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	if b := got.(api.GetHostBackups200JSONResponse).Body; b.Schedule != api.HostBackupScheduleOff || b.Keep != 90 {
		t.Fatalf("after off/90 = %s/%d", b.Schedule, b.Keep)
	}
	rows := audits()
	if len(rows) != 2 {
		t.Fatalf("%d audit rows, want 2", len(rows))
	}
	// The index cannot be read: the setting is still saved, and the answer is
	// the saved setting with nothing from the host, not a 503.
	bridge.writeIndex(t, strings.Repeat("item=SECRET-CONTENT\n", 2000))
	body, err = put(operator, api.HostBackupScheduleMonthly, 3)
	if err != nil {
		t.Fatalf("PUT with an unreadable index: %v", err)
	}
	// BKP-UX-3 D9: the receiving organization is a setting too; it is checked in its own test.
	if body.AlertOrganization == nil || body.AlertOrganization.Id != f.orgA {
		t.Fatalf("alert organization = %+v", body.AlertOrganization)
	}
	body.AlertOrganization = nil
	if raw, _ := json.Marshal(body); string(raw) != `{"available":true,"items":[],"keep":3,"restore_test":"weekly","schedule":"monthly","state":"idle"}` {
		t.Fatalf("PUT body with an unreadable index = %s", raw)
	}
	if _, err := server.GetHostBackups(f.as(t, operator), api.GetHostBackupsRequestObject{}); mfaHandlerErrorCode(err) != "host_backup_state_invalid" {
		t.Fatalf("GET with an unreadable index: %v", err)
	}
	if _, err := put(operator, api.HostBackupScheduleOff, 90); err != nil {
		t.Fatal(err)
	}
	bridge.writeIndex(t, hostBackupIndex)
	rows = audits()[:2]
	first, second := rows[0], rows[1]
	if first["actor"] != operator.ID || first["previous_schedule"] != "daily" || first["previous_keep"] != float64(7) || first["schedule"] != "weekly" || first["keep"] != float64(12) {
		t.Fatalf("first row %+v", first)
	}
	if second["previous_schedule"] != "weekly" || second["previous_keep"] != float64(12) || second["schedule"] != "off" || second["keep"] != float64(90) {
		t.Fatalf("second row %+v", second)
	}
	if saved, err := backupschedule.Read(f.ctx, f.q); err != nil || saved != (backupschedule.Setting{Schedule: "off", Keep: 90}) {
		t.Fatalf("stored = %+v, %v", saved, err)
	}
}

// BKP-UX-1 D14: a restore is recorded once, the first time the control plane
// sees it in the host's index, and again only for a different restore. The
// database it is recorded in may itself be a restored one.
func TestHostRestoreIsAuditedOnce(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	bridge := newHostBackupFixture(t)
	server := f.server
	server.hostUpgrade = bridge.server.hostUpgrade
	operator := f.cpAdmin(t, f.ownerA)
	read := func() api.HostBackups {
		t.Helper()
		got, err := server.GetHostBackups(f.as(t, operator), api.GetHostBackupsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		return got.(api.GetHostBackups200JSONResponse).Body
	}
	type row struct{ system, restoredAt, dump string } // dump "-" when the row has none
	audits := func() []row {
		t.Helper()
		rows, err := f.pool.Query(f.ctx, `SELECT COALESCE(actor_system,''), metadata->>'restored_at', CASE WHEN metadata ? 'dump' THEN metadata->>'dump' ELSE '-' END FROM audit_logs
			WHERE action='backup.restored' AND org_id IS NULL AND actor_user_id IS NULL AND target_type='control_plane_backup' ORDER BY created_at, id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.system, &r.restoredAt, &r.dump); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}

	bridge.writeIndex(t, "state=idle\n")
	if b := read(); b.LastRestore != nil || len(audits()) != 0 {
		t.Fatalf("never restored: %+v, %d rows", b.LastRestore, len(audits()))
	}
	// A dump name without a time is not a restore.
	bridge.writeIndex(t, "last_restore_dump=tunnex-a-manual.dump\n")
	if b := read(); b.LastRestore != nil || len(audits()) != 0 {
		t.Fatalf("name without a time: %+v, %d rows", b.LastRestore, len(audits()))
	}

	first := "last_restore_at=2026-12-10T08:00:00Z\nlast_restore_dump=tunnex-a-manual.dump\n"
	bridge.writeIndex(t, first)
	for i := 0; i < 3; i++ {
		if b := read(); b.LastRestore == nil || b.LastRestore.Dump == nil || *b.LastRestore.Dump != "tunnex-a-manual.dump" || !b.LastRestore.At.Equal(time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)) {
			t.Fatalf("last_restore = %+v", b.LastRestore)
		}
	}
	got := audits()
	if len(got) != 1 || got[0] != (row{"backup-restore", "2026-12-10T08:00:00Z", "tunnex-a-manual.dump"}) {
		t.Fatalf("after the first restore: %+v", got)
	}

	bridge.writeIndex(t, "last_restore_at=2026-12-12T09:30:00Z\nlast_restore_dump=tunnex-b-scheduled.dump\n")
	read()
	read()
	if got = audits(); len(got) != 2 || got[1] != (row{"backup-restore", "2026-12-12T09:30:00Z", "tunnex-b-scheduled.dump"}) {
		t.Fatalf("after the second restore: %+v", got)
	}

	// The trap: the restored database remembers whatever it remembered when the
	// dump was taken, here a NEWER time than the restore the index now names.
	if _, err := f.pool.Exec(f.ctx, `UPDATE system_settings SET value='2027-01-01T00:00:00Z' WHERE key='backup_restore_recorded'`); err != nil {
		t.Fatal(err)
	}
	bridge.writeIndex(t, "last_restore_at=2026-12-13T11:00:00Z\nlast_restore_dump=tunnex-c-prerestore.dump\n")
	read()
	read()
	if got = audits(); len(got) != 3 || got[2].restoredAt != "2026-12-13T11:00:00Z" {
		t.Fatalf("restore onto a database that remembered another: %+v", got)
	}
	// And a restored database that remembers nothing.
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM system_settings WHERE key='backup_restore_recorded'`); err != nil {
		t.Fatal(err)
	}
	read()
	read()
	if got = audits(); len(got) != 4 {
		t.Fatalf("restore onto a database with no record: %+v", got)
	}

	// The host could not name the dump (or named it with another suffix): the
	// restore is still returned and still recorded, without a dump or with it.
	bridge.writeIndex(t, "last_restore_at=2026-12-14T07:00:00Z\nlast_restore_dump=\n")
	for i := 0; i < 2; i++ {
		if b := read(); b.LastRestore == nil || b.LastRestore.Dump != nil || !b.LastRestore.At.Equal(time.Date(2026, 12, 14, 7, 0, 0, 0, time.UTC)) {
			t.Fatalf("restore without a dump name = %+v", b.LastRestore)
		}
	}
	if got = audits(); len(got) != 5 || got[4] != (row{"backup-restore", "2026-12-14T07:00:00Z", "-"}) {
		t.Fatalf("restore without a dump name: %+v", got)
	}
	bridge.writeIndex(t, "last_restore_at=2026-12-15T07:00:00Z\nlast_restore_dump=old.pgdump\n")
	if b := read(); b.LastRestore == nil || b.LastRestore.Dump == nil || *b.LastRestore.Dump != "old.pgdump" {
		t.Fatalf("restore from another suffix = %+v", b.LastRestore)
	}
	if got = audits(); len(got) != 6 || got[5].dump != "old.pgdump" {
		t.Fatalf("restore from another suffix: %+v", got)
	}
}

// A request the host never picked up stops blocking after fifteen minutes; a
// younger one is never removed.
func TestRequestHostBackupDropsARequestTheHostNeverRead(t *testing.T) {
	f := newHostBackupFixture(t)
	ctx := hostBackupAdmin()
	if _, err := f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{}); err != nil {
		t.Fatal(err)
	}
	request := filepath.Join(f.requests, "backup-request")
	age := func(d time.Duration) {
		t.Helper()
		at := time.Now().Add(-d)
		if err := os.Chtimes(request, at, at); err != nil {
			t.Fatal(err)
		}
	}
	state := func() api.HostBackupsState {
		t.Helper()
		got, err := f.server.GetHostBackups(ctx, api.GetHostBackupsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		return got.(api.GetHostBackups200JSONResponse).Body.State
	}
	age(14 * time.Minute)
	if state() != api.HostBackupStateRunning {
		t.Fatal("a young request did not read as running")
	}
	if _, err := os.Stat(request); err != nil {
		t.Fatal("a young request was removed")
	}
	age(16 * time.Minute)
	f.redis.FastForward(11 * time.Minute)
	// The POST itself clears the dead request and is accepted.
	if _, err := f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{}); err != nil {
		t.Fatalf("request after a dead one: %v", err)
	}
	if len(*f.audited) != 2 {
		t.Fatalf("audited %d requests, want 2", len(*f.audited))
	}
	age(16 * time.Minute)
	// The host has written its index since that request, so the minute of
	// grace after a 202 does not apply.
	f.writeIndex(t, "state=idle\nupdated_at="+time.Now().Add(2*time.Second).UTC().Format(time.RFC3339)+"\n")
	if state() != api.HostBackupStateIdle {
		t.Fatal("a dead request still read as running")
	}
	if _, err := os.Stat(request); !os.IsNotExist(err) {
		t.Fatal("a dead request was left in place")
	}
}

// The runner moves the request away before it writes `state=running`. For that
// moment there is no request file and the index is not running; the GET keeps
// the 202's promise for a minute unless the host has answered since.
func TestGetHostBackupsBridgesTheRunnerHandover(t *testing.T) {
	f := newHostBackupFixture(t)
	ctx := hostBackupAdmin()
	old := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	f.writeIndex(t, "state=failed\nreason_code=disk_space_low\nupdated_at="+old+"\n")
	read := func() api.HostBackups {
		t.Helper()
		got, err := f.server.GetHostBackups(ctx, api.GetHostBackupsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		return got.(api.GetHostBackups200JSONResponse).Body
	}
	if b := read(); b.State != api.HostBackupStateFailed {
		t.Fatalf("before any request: %s", b.State)
	}
	if _, err := f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{}); err != nil {
		t.Fatal(err)
	}
	// The runner took the request; the index still shows the old failure.
	if err := os.Remove(filepath.Join(f.requests, "backup-request")); err != nil {
		t.Fatal(err)
	}
	if b := read(); b.State != api.HostBackupStateRunning || b.ReasonCode != nil {
		t.Fatalf("during the handover: %s %v", b.State, b.ReasonCode)
	}
	// The host answers: its newer index is believed at once, whatever it says.
	now := time.Now().Add(time.Second).UTC().Format(time.RFC3339)
	f.writeIndex(t, "state=failed\nreason_code=database_unreachable\nupdated_at="+now+"\n")
	if b := read(); b.State != api.HostBackupStateFailed || b.ReasonCode == nil || *b.ReasonCode != api.HostBackupReasonDatabaseUnreachable {
		t.Fatalf("after the host answered: %s %v", b.State, b.ReasonCode)
	}
	f.writeIndex(t, "state=idle\nupdated_at="+now+"\n")
	if b := read(); b.State != api.HostBackupStateIdle {
		t.Fatalf("after the host finished: %s", b.State)
	}
	// A host that never answers is not reported as running past the minute.
	f.writeIndex(t, "state=idle\nupdated_at="+old+"\n")
	if b := read(); b.State != api.HostBackupStateRunning {
		t.Fatalf("inside the minute: %s", b.State)
	}
	if err := f.redis.Set("hostbackup:request", strconv.FormatInt(time.Now().Add(-61*time.Second).UnixMilli(), 10)); err != nil {
		t.Fatal(err)
	}
	if b := read(); b.State != api.HostBackupStateIdle {
		t.Fatalf("after the minute: %s", b.State)
	}
}

// A2: a running backup that stopped refreshing updated_at is dead. The GET
// says it failed, and the POST is accepted.
func TestDeadBackupIsReportedFailedAndDoesNotBlock(t *testing.T) {
	f := newHostBackupFixture(t)
	ctx := hostBackupAdmin()
	at := func(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339) }
	read := func() api.HostBackups {
		t.Helper()
		got, err := f.server.GetHostBackups(ctx, api.GetHostBackupsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		return got.(api.GetHostBackups200JSONResponse).Body
	}
	f.writeIndex(t, "state=running\nupdated_at="+at(5*time.Minute)+"\n")
	if b := read(); b.State != api.HostBackupStateRunning || b.ReasonCode != nil {
		t.Fatalf("live backup: %s", b.State)
	}
	_, err := f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{})
	hostBackupRefusal(t, err, 409, "backup_running")

	f.writeIndex(t, "state=running\nupdated_at="+at(16*time.Minute)+"\n")
	if b := read(); b.State != api.HostBackupStateFailed || b.ReasonCode == nil || *b.ReasonCode != api.HostBackupReasonBackupFailed {
		t.Fatalf("dead backup: %s %v", b.State, b.ReasonCode)
	}
	if _, err := f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{}); err != nil {
		t.Fatalf("request after a dead backup: %v", err)
	}
}

// A3: the host says whether its request unit is installed and enabled. When it
// is not, a backup cannot be requested here; the backups are still listed.
func TestHostBridgeKeyFeedsAvailable(t *testing.T) {
	ctx := hostBackupAdmin()
	item := "item=tunnex-20261212T100000Z-manual.dump|manual|2026-12-12T10:00:00Z|5|verified\n"
	for value, want := range map[string]bool{"on": true, "off": false, "unavailable": false} {
		f := newHostBackupFixture(t)
		f.writeIndex(t, "dir=/opt/tunnex/backups\nbridge="+value+"\ntimer=on\nstate=idle\n"+item)
		got, err := f.server.GetHostBackups(ctx, api.GetHostBackupsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		body := got.(api.GetHostBackups200JSONResponse).Body
		if body.Available != want || len(body.Items) != 1 || body.Directory == nil {
			t.Fatalf("bridge=%s body = %+v", value, body)
		}
		if raw, _ := json.Marshal(body); strings.Contains(string(raw), "bridge") {
			t.Fatalf("bridge=%s reached the body: %s", value, raw)
		}
		_, err = f.server.RequestHostBackup(ctx, api.RequestHostBackupRequestObject{})
		if want && err != nil {
			t.Fatalf("bridge=%s refused: %v", value, err)
		}
		if !want {
			hostBackupRefusal(t, err, 503, "host_backup_unavailable")
			f.noRequest(t)
		}
	}
}
