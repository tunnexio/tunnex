package http

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	nethttp "net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/authctx"
	"github.com/tunnexio/tunnex/apps/api/internal/backupcloud"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
)

const destinationSecret = "BACKUP-SECRET-never-returned-0123"

func strp(s string) *string { return &s }
func intp(n int) *int       { return &n }

func destinationS3Input(endpoint string) *api.HostBackupDestinationInput {
	return &api.HostBackupDestinationInput{Provider: api.HostBackupProviderS3, Endpoint: strp(endpoint), Bucket: strp("acme-backups"),
		Region: strp("eu-west-1"), Prefix: strp("tunnex/prod"), AccessKeyId: strp("AKIAEXAMPLE"), SecretAccessKey: strp(destinationSecret),
		LockDays: intp(30), KeepInCloud: intp(14)}
}

// BKP-UX-2 D4: deployment administrators from a human browser session only.
func TestHostBackupDestinationRequiresDeploymentAdminAndHumanSession(t *testing.T) {
	sealer, _ := crypto.NewSealer(bytes.Repeat([]byte{1}, 32))
	server := apiServer{backupCloud: backupcloud.NewService(nil, sealer, true)}
	refusals := map[string]*authctx.Principal{
		"org owner":  {UserID: uuid.New(), SessionID: "s", EmailVerified: true, Roles: map[uuid.UUID]string{uuid.New(): "owner"}},
		"unverified": {UserID: uuid.New(), SessionID: "s", CPAdmin: true},
		"no session": {UserID: uuid.New(), EmailVerified: true, CPAdmin: true},
		"bearer":     {UserID: uuid.New(), SessionID: "s", EmailVerified: true, CPAdmin: true, AuthMethod: authctx.AuthBearer},
	}
	calls := func(ctx context.Context) []error {
		_, e1 := server.GetHostBackupDestination(ctx, api.GetHostBackupDestinationRequestObject{})
		_, e2 := server.UpdateHostBackupDestination(ctx, api.UpdateHostBackupDestinationRequestObject{Body: &api.HostBackupDestinationInput{Provider: api.HostBackupProviderNone}})
		_, e3 := server.TestHostBackupDestination(ctx, api.TestHostBackupDestinationRequestObject{Body: destinationS3Input("https://s3.test")})
		return []error{e1, e2, e3}
	}
	for _, err := range calls(context.Background()) {
		if err == nil {
			t.Fatal("anonymous caller admitted")
		}
	}
	for name, p := range refusals {
		for i, err := range calls(authctx.WithPrincipal(context.Background(), p)) {
			if err == nil {
				t.Fatalf("%s admitted to operation %d", name, i)
			}
		}
	}
	for _, err := range calls(authctx.WithPrincipal(context.Background(), refusals["bearer"])) {
		hostBackupRefusal(t, err, 403, "human_session_required")
	}
	// No service: the endpoints say so instead of failing obscurely.
	_, err := apiServer{}.GetHostBackupDestination(hostBackupAdmin(), api.GetHostBackupDestinationRequestObject{})
	hostBackupRefusal(t, err, 503, "backup_destination_unavailable")
}

// fakeDestination answers the probe: PUT, GET, DELETE.
type fakeDestination struct {
	mu            sync.Mutex
	objects       map[string][]byte
	denyPut       bool
	denyDel       bool
	requests      int
	noObjectLock  bool
	denyMultipart bool
	lockedWrites  int
	aborted       int
}

func (f *fakeDestination) ServeHTTP(w nethttp.ResponseWriter, r *nethttp.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if !strings.HasPrefix(r.URL.Path, "/acme-backups/tunnex/prod/.tunnex-probe") || strings.Contains(r.Header.Get("Authorization"), destinationSecret) {
		w.WriteHeader(400)
		return
	}
	locked := r.Header.Get("x-amz-object-lock-mode") != ""
	if locked {
		f.lockedWrites++
	}
	switch {
	case r.Method == nethttp.MethodPut && locked && f.noObjectLock:
		w.WriteHeader(400)
		return
	case r.Method == nethttp.MethodPost && r.URL.Query().Has("uploads"):
		if f.denyMultipart {
			w.WriteHeader(403)
			return
		}
		_, _ = w.Write([]byte("<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>"))
		return
	case r.Method == nethttp.MethodDelete && r.URL.Query().Get("uploadId") != "":
		f.aborted++
		w.WriteHeader(204)
		return
	}
	switch r.Method {
	case nethttp.MethodPut:
		if f.denyPut {
			w.WriteHeader(403)
			_, _ = w.Write([]byte("<Error>AccessDenied for " + destinationSecret + "</Error>"))
			return
		}
		f.objects[r.URL.Path] = body
	case nethttp.MethodGet:
		_, _ = w.Write(f.objects[r.URL.Path])
	case nethttp.MethodDelete:
		if f.denyDel {
			w.WriteHeader(403)
			return
		}
		delete(f.objects, r.URL.Path)
		w.WriteHeader(204)
	}
}

// The setting is sealed, the GET never returns the secret, every change is
// one deployment audit row without a secret, endpoint or bucket, and a test
// is audited whether it passed or failed.
func TestHostBackupDestinationSavesTestsAndAudits(t *testing.T) {
	f := newRBAC0Fixture(t, false)
	sealer, err := crypto.NewSealer(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	server := f.server
	server.backupCloud = backupcloud.NewService(f.q, sealer, true)
	dest := &fakeDestination{objects: map[string][]byte{}}
	storage := httptest.NewServer(dest)
	defer storage.Close()
	audits := func(action string) []map[string]any {
		rows, err := f.pool.Query(f.ctx, `SELECT org_id IS NULL, target_type, target_id, metadata FROM audit_logs WHERE action=$1 ORDER BY created_at, id`, action)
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
			for _, leak := range []string{destinationSecret, storage.URL, "acme-backups", "AKIAEXAMPLE", "tunnex/prod"} {
				if strings.Contains(string(raw), leak) {
					t.Fatalf("audit row holds %q: %s", leak, raw)
				}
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
	operator := f.cpAdmin(t, f.ownerA)
	for name, u := range map[string]sqlc.User{"owner": f.ownerA, "admin": f.adminA, "member": f.memberA} {
		if _, err := server.UpdateHostBackupDestination(f.as(t, u), api.UpdateHostBackupDestinationRequestObject{Body: destinationS3Input(storage.URL)}); mfaHandlerErrorCode(err) != "cp_admin_required" {
			t.Fatalf("%s changed the backup destination: %v", name, err)
		}
	}
	ctx := f.as(t, operator)
	got, err := server.GetHostBackupDestination(ctx, api.GetHostBackupDestinationRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(got.(api.GetHostBackupDestination200JSONResponse).Body); string(raw) != `{"configured":false,"credentials_configured":false,"keep_in_cloud":0,"lock_days":0,"provider":"none"}` {
		t.Fatalf("GET before any setting = %s", raw)
	}
	// A field the service refuses is named, with what to do, and nothing is stored.
	bad := destinationS3Input(storage.URL)
	bad.Region = strp("")
	_, err = server.UpdateHostBackupDestination(ctx, api.UpdateHostBackupDestinationRequestObject{Body: bad})
	if ae := hostBackupRefusal(t, err, 400, "invalid_backup_destination"); !strings.Contains(ae.Message, "region") {
		t.Fatalf("message %q", ae.Message)
	}
	if len(audits(backupcloud.AuditDestinationUpdated)) != 0 {
		t.Fatal("a refused change was audited")
	}
	put, err := server.UpdateHostBackupDestination(ctx, api.UpdateHostBackupDestinationRequestObject{Body: destinationS3Input(storage.URL)})
	if err != nil {
		t.Fatal(err)
	}
	body := put.(api.UpdateHostBackupDestination200JSONResponse).Body
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), destinationSecret) || !body.Configured || !body.CredentialsConfigured || body.LockDays != 30 || body.KeepInCloud != 14 || *body.Bucket != "acme-backups" {
		t.Fatalf("PUT body = %s", raw)
	}
	var stored string
	if err := f.pool.QueryRow(f.ctx, `SELECT value FROM system_settings WHERE key='backup_destination'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, destinationSecret) || strings.Contains(stored, "acme-backups") {
		t.Fatal("the destination is stored unsealed")
	}
	// Saved again without the secret: kept, because nothing about the destination changed.
	again := destinationS3Input(storage.URL)
	again.SecretAccessKey = nil
	if _, err := server.UpdateHostBackupDestination(ctx, api.UpdateHostBackupDestinationRequestObject{Body: again}); err != nil {
		t.Fatal(err)
	}
	// Another endpoint without the secret is refused: credentials do not follow.
	moved := destinationS3Input("https://elsewhere.example.test")
	moved.SecretAccessKey = nil
	_, err = server.UpdateHostBackupDestination(ctx, api.UpdateHostBackupDestinationRequestObject{Body: moved})
	hostBackupRefusal(t, err, 400, "invalid_backup_destination")

	// Test connection with the saved secret, and with delete refused.
	test := func() (api.HostBackupDestinationTestResult, error) {
		in := destinationS3Input(storage.URL)
		in.SecretAccessKey = nil
		got, err := server.TestHostBackupDestination(ctx, api.TestHostBackupDestinationRequestObject{Body: in})
		if err != nil {
			return api.HostBackupDestinationTestResult{}, err
		}
		return got.(api.TestHostBackupDestination200JSONResponse).Body, nil
	}
	if res, err := test(); err != nil || !res.Ok || !res.CanDelete {
		t.Fatalf("test: %+v %v", res, err)
	}
	// F5: lock days 30 is saved, so the test wrote a locked object and checked multipart.
	if dest.lockedWrites != 1 || dest.aborted != 1 {
		t.Fatalf("locked writes %d, multipart aborted %d", dest.lockedWrites, dest.aborted)
	}
	dest.denyDel = true
	if res, err := test(); err != nil || res.CanDelete {
		t.Fatalf("least-privilege test: %+v %v", res, err)
	}
	dest.noObjectLock = true
	_, err = test()
	hostBackupRefusal(t, err, 503, "backup_destination_lock_unavailable")
	dest.noObjectLock = false
	dest.denyMultipart = true
	_, err = test()
	hostBackupRefusal(t, err, 503, "backup_destination_multipart_denied")
	dest.denyMultipart = false
	dest.denyPut = true
	_, err = test()
	ae := hostBackupRefusal(t, err, 503, "backup_destination_denied")
	if strings.Contains(ae.Message, destinationSecret) || strings.Contains(ae.Message, "AccessDenied") {
		t.Fatal("provider text reached the message")
	}
	tested := audits(backupcloud.AuditDestinationTested)
	if len(tested) != 5 || tested[0]["result"] != "passed" || tested[1]["can_delete"] != false || tested[2]["reason_code"] != "cloud_lock_unavailable" ||
		tested[3]["reason_code"] != "cloud_multipart_denied" || tested[4]["result"] != "failed" || tested[4]["reason_code"] != "cloud_denied" {
		t.Fatalf("test audits %v", tested)
	}
	// Removed: cloud copies off, audited with the provider it had.
	if _, err := server.UpdateHostBackupDestination(ctx, api.UpdateHostBackupDestinationRequestObject{Body: &api.HostBackupDestinationInput{Provider: api.HostBackupProviderNone}}); err != nil {
		t.Fatal(err)
	}
	got, _ = server.GetHostBackupDestination(ctx, api.GetHostBackupDestinationRequestObject{})
	if got.(api.GetHostBackupDestination200JSONResponse).Body.Configured {
		t.Fatal("removed destination still configured")
	}
	updated := audits(backupcloud.AuditDestinationUpdated)
	if len(updated) != 3 || updated[0]["credentials_replaced"] != true || updated[1]["credentials_replaced"] != false || updated[2]["provider"] != "none" || updated[2]["previous_provider"] != "s3" {
		t.Fatalf("update audits %v", updated)
	}
	// Removing again when nothing is saved writes no row.
	if _, err := server.UpdateHostBackupDestination(ctx, api.UpdateHostBackupDestinationRequestObject{Body: &api.HostBackupDestinationInput{Provider: api.HostBackupProviderNone}}); err != nil {
		t.Fatal(err)
	}
	if len(audits(backupcloud.AuditDestinationUpdated)) != 3 {
		t.Fatal("removing nothing was audited")
	}
}

// BKP-UX-2 D12: the host's cloud keys reach the backups body; items in the
// cloud say when they got there.
func TestHostBackupsBodyCarriesTheCloudCopy(t *testing.T) {
	f := newHostBackupFixture(t)
	f.writeIndex(t, hostBackupIndex)
	writeFile(t, f.status+"/backups-cloud", `cloud_state=idle
cloud_updated_at=2026-12-13T10:05:00Z
cloud_last_success_at=2026-12-12T10:02:00Z
cloud_last_failure_at=2026-12-13T10:05:00Z
cloud_last_failure_reason=cloud_unreachable
cloud_item=tunnex-20261212T100000Z-scheduled.dump|2026-12-12T10:02:00Z
`)
	got, err := f.server.GetHostBackups(hostBackupAdmin(), api.GetHostBackupsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	b := got.(api.GetHostBackups200JSONResponse).Body
	raw, _ := json.Marshal(b.Cloud)
	if string(raw) != `{"last_failure":{"at":"2026-12-13T10:05:00Z","reason_code":"cloud_unreachable"},"last_success_at":"2026-12-12T10:02:00Z","state":"idle","updated_at":"2026-12-13T10:05:00Z"}` {
		t.Fatalf("cloud = %s", raw)
	}
	if b.Items[0].Cloud == nil || b.Items[0].Cloud.UploadedAt.Format("2006-01-02T15:04:05Z") != "2026-12-12T10:02:00Z" || b.Items[1].Cloud != nil {
		t.Fatalf("items %+v", b.Items)
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// BKP-UX-2 F8: six connection tests a minute for the deployment.
func TestHostBackupDestinationTestIsRateLimited(t *testing.T) {
	f := newHostBackupFixture(t)
	sealer, _ := crypto.NewSealer(bytes.Repeat([]byte{1}, 32))
	server := f.server
	server.backupCloud = backupcloud.NewService(nil, sealer, true)
	for i := 0; i < 6; i++ {
		// Invalid input still spends a test: the budget is taken before any work.
		_, _ = server.TestHostBackupDestination(hostBackupAdmin(), api.TestHostBackupDestinationRequestObject{Body: destinationS3Input("http://10.0.0.1")})
	}
	_, err := server.TestHostBackupDestination(hostBackupAdmin(), api.TestHostBackupDestinationRequestObject{Body: destinationS3Input("http://10.0.0.1")})
	if ae := hostBackupRefusal(t, err, 429, "rate_limited"); ae.RetryAfter <= 0 {
		t.Fatal("no Retry-After")
	}
	_, err = apiServer{backupCloud: server.backupCloud}.TestHostBackupDestination(hostBackupAdmin(), api.TestHostBackupDestinationRequestObject{Body: destinationS3Input("https://s3.test")})
	hostBackupRefusal(t, err, 503, "backup_destination_unavailable")
}
