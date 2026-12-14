package http

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
)

const hostRestoreTestLines = `restore_test_at=2026-12-13T03:10:00Z
restore_test_result=failed
restore_test_reason=schema_mismatch
restore_test_dump=tunnex-20261213T030000Z-scheduled.dump
restore_test_seconds=42
restore_test_skipped_at=2026-12-13T09:00:00Z
restore_test_skip_reason=upgrade_running
`

// BKP-UX-3 D7: the GET returns the setting and the last test exactly; nothing
// else of the index changes.
func TestGetHostBackupsRestoreTest(t *testing.T) {
	f := newHostBackupFixture(t)
	f.writeIndex(t, hostBackupIndex+hostRestoreTestLines)
	got, err := f.server.GetHostBackups(hostBackupAdmin(), api.GetHostBackupsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	body := got.(api.GetHostBackups200JSONResponse).Body
	raw, _ := json.Marshal(struct {
		RestoreTest api.HostBackupRestoreTest  `json:"restore_test"`
		Last        *api.HostRestoreTestRecord `json:"last"`
		Skip        *api.HostRestoreTestSkip   `json:"skip"`
	}{body.RestoreTest, body.LastRestoreTest, body.LastRestoreTestSkip})
	want := `{"restore_test":"weekly","last":{"at":"2026-12-13T03:10:00Z","dump":"tunnex-20261213T030000Z-scheduled.dump","duration_seconds":42,"reason_code":"schema_mismatch","result":"failed"},` +
		`"skip":{"at":"2026-12-13T09:00:00Z","reason_code":"upgrade_running"}}`
	if string(raw) != want {
		t.Fatalf("restore test =\n%s\nwant\n%s", raw, want)
	}
	if len(body.Items) != 2 || body.State != api.HostBackupStateFailed {
		t.Fatalf("index fields changed: %+v", body)
	}
	// A pass carries no reason; an index without the keys has no record.
	f.writeIndex(t, hostBackupIndex+"restore_test_at=2026-12-13T03:10:00Z\nrestore_test_result=passed\nrestore_test_reason=schema_mismatch\n")
	got, _ = f.server.GetHostBackups(hostBackupAdmin(), api.GetHostBackupsRequestObject{})
	if b := got.(api.GetHostBackups200JSONResponse).Body; b.LastRestoreTest == nil || b.LastRestoreTest.ReasonCode != nil || b.LastRestoreTest.Dump != nil ||
		b.LastRestoreTest.DurationSeconds != nil || b.LastRestoreTestSkip != nil {
		t.Fatalf("passed = %+v", b.LastRestoreTest)
	}
	f.writeIndex(t, hostBackupIndex)
	got, _ = f.server.GetHostBackups(hostBackupAdmin(), api.GetHostBackupsRequestObject{})
	if b := got.(api.GetHostBackups200JSONResponse).Body; b.LastRestoreTest != nil || b.LastRestoreTestSkip != nil || b.RestoreTest != api.HostBackupRestoreTestWeekly {
		t.Fatalf("no keys = %+v", b)
	}
}

func TestUpdateHostBackupRestoreTestValidates(t *testing.T) {
	f := newHostBackupFixture(t)
	put := func(server apiServer, ctx context.Context, body *api.HostBackupRestoreTestInput) error {
		_, err := server.UpdateHostBackupRestoreTest(ctx, api.UpdateHostBackupRestoreTestRequestObject{Body: body})
		return err
	}
	for _, bad := range []*api.HostBackupRestoreTestInput{nil, {RestoreTest: "daily"}, {RestoreTest: ""}, {RestoreTest: "Weekly"}} {
		hostBackupRefusal(t, put(f.server, hostBackupAdmin(), bad), 400, "invalid_request")
	}
	hostBackupRefusal(t, put(apiServer{}, hostBackupAdmin(), &api.HostBackupRestoreTestInput{RestoreTest: api.HostBackupRestoreTestOff}), 503, "host_backup_unavailable")
	for name, ctx := range map[string]context.Context{
		"anonymous":  context.Background(),
		"org owner":  authctx.WithPrincipal(context.Background(), &authctx.Principal{UserID: uuid.New(), SessionID: "s", EmailVerified: true, Roles: map[uuid.UUID]string{uuid.New(): "owner"}}),
		"unverified": authctx.WithPrincipal(context.Background(), &authctx.Principal{UserID: uuid.New(), SessionID: "s", CPAdmin: true}),
	} {
		if err := put(f.server, ctx, &api.HostBackupRestoreTestInput{RestoreTest: api.HostBackupRestoreTestOff}); err == nil {
			t.Fatalf("%s changed the restore test setting", name)
		}
	}
}

// Saved, read back by the GET (and by the schedule's default when unsaved),
// audited once per change with the previous value, never on a no-op.
func TestUpdateHostBackupRestoreTestSavesAndAudits(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	bridge := newHostBackupFixture(t)
	bridge.writeIndex(t, hostBackupIndex)
	server := f.server
	server.hostUpgrade = bridge.server.hostUpgrade
	operator := f.cpAdmin(t, f.ownerA)
	put := func(u sqlc.User, value api.HostBackupRestoreTest) (api.HostBackups, error) {
		got, err := server.UpdateHostBackupRestoreTest(f.as(t, u), api.UpdateHostBackupRestoreTestRequestObject{Body: &api.HostBackupRestoreTestInput{RestoreTest: value}})
		if err != nil {
			return api.HostBackups{}, err
		}
		return got.(api.UpdateHostBackupRestoreTest200JSONResponse).Body, nil
	}
	audits := func() []map[string]any {
		rows, err := f.pool.Query(f.ctx, `SELECT org_id IS NULL, target_type, target_id, metadata FROM audit_logs
			WHERE action='control_plane.backup_restore_test_updated' ORDER BY created_at, id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []map[string]any
		for rows.Next() {
			var deployment bool
			var targetType, targetID string
			var raw []byte
			if err := rows.Scan(&deployment, &targetType, &targetID, &raw); err != nil {
				t.Fatal(err)
			}
			if !deployment || targetType != "control_plane_backup" || targetID != "deployment" {
				t.Fatalf("audit scope %v %s %s", deployment, targetType, targetID)
			}
			m := map[string]any{}
			_ = json.Unmarshal(raw, &m)
			out = append(out, m)
		}
		return out
	}
	if _, err := put(f.ownerA, api.HostBackupRestoreTestOff); mfaHandlerErrorCode(err) != "cp_admin_required" {
		t.Fatalf("an organization owner changed the setting: %v", err)
	}
	// Nothing saved, schedule daily: weekly. Saving weekly is no change.
	if _, err := put(operator, api.HostBackupRestoreTestWeekly); err != nil {
		t.Fatal(err)
	}
	if len(audits()) != 0 {
		t.Fatal("saving the setting in effect was audited")
	}
	body, err := put(operator, api.HostBackupRestoreTestMonthly)
	if err != nil {
		t.Fatal(err)
	}
	if body.RestoreTest != api.HostBackupRestoreTestMonthly || len(body.Items) != 2 || body.Schedule != api.HostBackupScheduleDaily {
		t.Fatalf("PUT body = %+v", body)
	}
	if _, err := put(operator, api.HostBackupRestoreTestOff); err != nil {
		t.Fatal(err)
	}
	got, err := server.GetHostBackups(f.as(t, operator), api.GetHostBackupsRequestObject{})
	if err != nil || got.(api.GetHostBackups200JSONResponse).Body.RestoreTest != api.HostBackupRestoreTestOff {
		t.Fatalf("GET after off: %+v %v", got, err)
	}
	rows := audits()
	if len(rows) != 2 || rows[0]["previous_restore_test"] != "weekly" || rows[0]["restore_test"] != "monthly" ||
		rows[1]["previous_restore_test"] != "monthly" || rows[1]["restore_test"] != "off" {
		t.Fatalf("audit rows %+v", rows)
	}
	// An unreadable index does not turn a saved setting into a failure.
	bridge.writeIndex(t, strings.Repeat("item=SECRET\n", 2000))
	if body, err := put(operator, api.HostBackupRestoreTestWeekly); err != nil || body.RestoreTest != api.HostBackupRestoreTestWeekly || len(body.Items) != 0 {
		t.Fatalf("PUT with an unreadable index: %+v %v", body, err)
	}
	// With the schedule off and the restore-test row removed, the default is off.
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM system_settings WHERE key='backup_restore_test'`); err != nil {
		t.Fatal(err)
	}
	bridge.writeIndex(t, hostBackupIndex)
	if _, err := server.UpdateHostBackupSchedule(f.as(t, operator), api.UpdateHostBackupScheduleRequestObject{Body: &api.HostBackupScheduleInput{Schedule: api.HostBackupScheduleOff, Keep: 7}}); err != nil {
		t.Fatal(err)
	}
	got, err = server.GetHostBackups(f.as(t, operator), api.GetHostBackupsRequestObject{})
	if err != nil || got.(api.GetHostBackups200JSONResponse).Body.RestoreTest != api.HostBackupRestoreTestOff {
		t.Fatalf("default with the schedule off: %+v %v", got, err)
	}
}

// BKP-UX-3 D9 (review R2): the one organization that receives backup alerts.
// By default the oldest one a deployment administrator owns; changeable only to
// an organization the caller administers; audited once per change.
func TestHostBackupAlertOrganization(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	bridge := newHostBackupFixture(t)
	bridge.writeIndex(t, hostBackupIndex)
	server := f.server
	server.hostUpgrade = bridge.server.hostUpgrade
	operator := f.cpAdmin(t, f.ownerA)
	other := f.cpAdmin(t, f.multi) // owner of orgB, member of orgA
	get := func(u sqlc.User) api.HostBackups {
		t.Helper()
		got, err := server.GetHostBackups(f.as(t, u), api.GetHostBackupsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		return got.(api.GetHostBackups200JSONResponse).Body
	}
	put := func(u sqlc.User, org uuid.UUID) (api.HostBackups, error) {
		got, err := server.UpdateHostBackupAlertOrganization(f.as(t, u), api.UpdateHostBackupAlertOrganizationRequestObject{Body: &api.HostBackupAlertOrganizationInput{OrganizationId: org}})
		if err != nil {
			return api.HostBackups{}, err
		}
		return got.(api.UpdateHostBackupAlertOrganization200JSONResponse).Body, nil
	}
	audits := func() int {
		var n int
		if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_logs WHERE action='control_plane.backup_alert_org_updated' AND org_id IS NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if b := get(operator); b.AlertOrganization == nil || b.AlertOrganization.Id != f.orgA {
		t.Fatalf("default = %+v", b.AlertOrganization)
	}
	if _, err := put(f.adminA, f.orgA); mfaHandlerErrorCode(err) != "cp_admin_required" {
		t.Fatalf("an organization admin changed it: %v", err)
	}
	if _, err := put(operator, f.orgB); mfaHandlerErrorCode(err) != "alert_organization_not_allowed" {
		t.Fatalf("an organization the caller does not administer was accepted: %v", err)
	}
	if _, err := put(other, f.orgA); mfaHandlerErrorCode(err) != "alert_organization_not_allowed" {
		t.Fatalf("a plain membership was enough: %v", err)
	}
	if _, err := put(other, uuid.New()); mfaHandlerErrorCode(err) != "invalid_request" {
		t.Fatalf("an unknown organization: %v", err)
	}
	if audits() != 0 {
		t.Fatal("a refused change was audited")
	}
	body, err := put(other, f.orgB)
	if err != nil || body.AlertOrganization == nil || body.AlertOrganization.Id != f.orgB {
		t.Fatalf("PUT = %+v %v", body.AlertOrganization, err)
	}
	if _, err := put(other, f.orgB); err != nil {
		t.Fatal(err)
	}
	if audits() != 1 {
		t.Fatalf("audit rows = %d, want 1", audits())
	}
	if b := get(operator); b.AlertOrganization == nil || b.AlertOrganization.Id != f.orgB {
		t.Fatalf("GET after the change = %+v", b.AlertOrganization)
	}
	hostBackupRefusal(t, func() error {
		_, err := apiServer{}.UpdateHostBackupAlertOrganization(hostBackupAdmin(), api.UpdateHostBackupAlertOrganizationRequestObject{Body: &api.HostBackupAlertOrganizationInput{OrganizationId: f.orgA}})
		return err
	}(), 503, "host_backup_unavailable")
}
