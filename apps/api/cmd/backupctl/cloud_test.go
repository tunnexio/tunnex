package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/backup"
	"github.com/tunnexio/tunnex/apps/api/internal/backupcloud"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/testpostgres"
)

const cloudSecret = "CLOUD-SECRET-never-printed-987"

// fakeBucket is a path-style S3 endpoint for small objects.
type fakeBucket struct {
	mu      sync.Mutex
	objects map[string][]byte
	deny    map[string]int
}

func (f *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if code := f.deny[r.Method]; code != 0 {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(cloudSecret))
		return
	}
	key := r.URL.Path
	switch {
	case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, "/bucket/"+r.URL.Query().Get("prefix")) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		var out strings.Builder
		out.WriteString("<ListBucketResult>")
		for _, k := range keys {
			out.WriteString("<Contents><Key>" + strings.TrimPrefix(k, "/bucket/") + "</Key><Size>" + strconv.Itoa(len(f.objects[k])) + "</Size></Contents>")
		}
		out.WriteString("<IsTruncated>false</IsTruncated></ListBucketResult>")
		_, _ = w.Write([]byte(out.String()))
	case r.Method == http.MethodPost && r.URL.Query().Has("uploads"):
		_, _ = w.Write([]byte("<InitiateMultipartUploadResult><UploadId>probe-1</UploadId></InitiateMultipartUploadResult>"))
	case r.Method == http.MethodDelete && r.URL.Query().Get("uploadId") != "":
		w.WriteHeader(204)
	case r.Method == http.MethodPut:
		f.objects[key] = body
	case r.Method == http.MethodHead:
		if data, ok := f.objects[key]; ok {
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		} else {
			w.WriteHeader(404)
		}
	case r.Method == http.MethodGet:
		if data, ok := f.objects[key]; ok {
			_, _ = w.Write(data)
		} else {
			w.WriteHeader(404)
		}
	case r.Method == http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(204)
	}
}

func cloudFixture(t *testing.T) (*fakeBucket, backupcloud.Destination) {
	t.Helper()
	t.Setenv("TUNNEX_BACKUP_STORAGE_ALLOW_INSECURE", "true")
	bucket := &fakeBucket{objects: map[string][]byte{}, deny: map[string]int{}}
	server := httptest.NewServer(bucket)
	t.Cleanup(server.Close)
	return bucket, backupcloud.Destination{Provider: "s3", Endpoint: server.URL, Bucket: "bucket", Region: "us-east-1", Prefix: "tunnex",
		AccessKeyID: "AKIA", SecretAccessKey: cloudSecret, KeepInCloud: 1}
}

type cloudRun struct {
	code           int
	stdout, stderr string
}

func runCloudWith(t *testing.T, master []byte, dest *backupcloud.Destination, stdin []byte, args ...string) cloudRun {
	t.Helper()
	var out, errOut bytes.Buffer
	load := func(context.Context) (backupcloud.Destination, bool, error) {
		if dest == nil {
			return backupcloud.Destination{}, false, nil
		}
		return *dest, true, nil
	}
	code := runCloud(context.Background(), cloudEnv{master: master, load: load}, args, bytes.NewReader(stdin), &out, &errOut)
	r := cloudRun{code: code, stdout: out.String(), stderr: errOut.String()}
	for _, leak := range []string{cloudSecret, hex.EncodeToString(master)} {
		if strings.Contains(r.stderr, leak) || strings.Contains(r.stdout, leak) && args[0] != "fetch" {
			t.Fatalf("%v printed a secret", args)
		}
	}
	return r
}

func testManifest(t *testing.T, master, dump []byte) []byte {
	t.Helper()
	sealer, _ := crypto.NewSealer(master)
	sum := sha256.Sum256(dump)
	var buf bytes.Buffer
	if err := backup.NewManifestWithDump(sealer, 260, "manual", hex.EncodeToString(sum[:])).Write(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const cloudDump = "tunnex-20261213T100000Z-scheduled.dump"

func TestCloudUploadFetchListPrune(t *testing.T) {
	master := bytes.Repeat([]byte{3}, 32)
	bucket, dest := cloudFixture(t)
	dump := []byte("PGDMP-cloud-test-dump")
	manifest := testManifest(t, master, dump)
	up := func(name string, data []byte) cloudRun {
		return runCloudWith(t, master, &dest, data, "upload", "--name", name, "--size", strconv.Itoa(len(data)))
	}
	if r := up(cloudDump, dump); r.code != 0 || r.stdout != "uploaded "+cloudDump+"\n" {
		t.Fatalf("upload dump: %+v", r)
	}
	if r := up(backupcloud.ManifestOf(cloudDump), manifest); r.code != 0 {
		t.Fatalf("upload manifest: %+v", r)
	}
	if r := up(cloudDump, dump); r.code != 0 || r.stdout != "already "+cloudDump+"\n" {
		t.Fatalf("second upload: %+v", r)
	}
	if bytes.Contains(bucket.objects["/bucket/tunnex/"+cloudDump+".enc"], dump) {
		t.Fatal("dump stored in plain text")
	}
	// Fetch with the destination on standard input, as on a new server.
	destJSON, _ := json.Marshal(dest)
	r := runCloudWith(t, master, nil, destJSON, "fetch", "--name", cloudDump, "--destination-stdin")
	if r.code != 0 || r.stdout != string(dump) {
		t.Fatalf("fetch: %+v", r)
	}
	r = runCloudWith(t, master, nil, destJSON, "fetch", "--name", backupcloud.ManifestOf(cloudDump), "--destination-stdin")
	if r.code != 0 || r.stdout != string(manifest) {
		t.Fatalf("fetch manifest: %+v", r)
	}
	if r := runCloudWith(t, bytes.Repeat([]byte{4}, 32), &dest, nil, "fetch", "--name", cloudDump); r.code != 2 || !strings.Contains(r.stderr, "reason=cloud_key_mismatch") || !strings.Contains(r.stderr, "master key") {
		t.Fatalf("wrong key: %+v", r)
	}
	if r := runCloudWith(t, master, &dest, nil, "list"); r.code != 0 || r.stdout != cloudDump+"\n" {
		t.Fatalf("list: %+v", r)
	}
	if r := runCloudWith(t, master, &dest, nil, "destination-check"); r.code != 0 || r.stdout != "ok can_delete=true\n" {
		t.Fatalf("check: %+v", r)
	}
	// keep_in_cloud=1: of two scheduled copies this server made, the older goes.
	newer := "tunnex-20261214T100000Z-scheduled.dump"
	up(newer, dump)
	up(backupcloud.ManifestOf(newer), manifest)
	r = runCloudWith(t, master, &dest, []byte(cloudDump+"\n"+newer+"\nnot-a-backup\n"), "prune")
	if r.code != 0 || r.stdout != "deleted="+cloudDump+"\n" {
		t.Fatalf("prune: %+v", r)
	}
	if _, ok := bucket.objects["/bucket/tunnex/"+cloudDump+".enc"]; ok {
		t.Fatal("pruned copy still there")
	}
}

func TestCloudRefusalsAndExitCodes(t *testing.T) {
	master := bytes.Repeat([]byte{3}, 32)
	bucket, dest := cloudFixture(t)
	// No destination: exit 3, nothing else.
	if r := runCloudWith(t, master, nil, []byte("x"), "upload", "--name", cloudDump, "--size", "1"); r.code != 3 || r.stdout != "" {
		t.Fatalf("not configured: %+v", r)
	}
	// Usage: names that are not backup names, a missing or bad size, unknown flags.
	for _, args := range [][]string{
		{"upload", "--name", "../../etc/shadow", "--size", "1"},
		{"upload", "--name", cloudDump},
		{"upload", "--name", cloudDump, "--size", "-1"},
		{"upload", "--name", cloudDump, "--size", "1", "--destination-stdin"},
		{"fetch"},
		{"fetch", "--name", cloudDump, "--bogus"},
		{"list", "extra"},
	} {
		if r := runCloudWith(t, master, &dest, nil, args...); r.code != 64 {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	bucket.deny[http.MethodPut] = 403
	r := runCloudWith(t, master, &dest, []byte("abc"), "upload", "--name", cloudDump, "--size", "3")
	if r.code != 4 || !strings.HasSuffix(r.stderr, "reason=cloud_denied\n") {
		t.Fatalf("denied: %+v", r)
	}
	delete(bucket.deny, http.MethodPut)
	if r := runCloudWith(t, master, &dest, []byte("ab"), "upload", "--name", cloudDump, "--size", "3"); r.code != 4 || !strings.Contains(r.stderr, "reason=cloud_integrity_failed") {
		t.Fatalf("short stream: %+v", r)
	}
	if r := runCloudWith(t, master, &dest, nil, "fetch", "--name", cloudDump); r.code != 4 || !strings.Contains(r.stderr, "reason=cloud_not_found") {
		t.Fatalf("missing: %+v", r)
	}
	if r := runCloudWith(t, master, nil, []byte(`{"provider":"s3"}`), "list", "--destination-stdin"); r.code != 64 || strings.Contains(r.stderr, "provider") && !strings.Contains(r.stderr, "Amazon") {
		t.Fatalf("bad destination file: %+v", r)
	}
}

// The destination comes from the database when it is not given on standard input.
func TestCloudReadsTheSavedDestination(t *testing.T) {
	ctx, pool := testpostgres.New(t)
	master := bytes.Repeat([]byte{5}, 32)
	sealer, _ := crypto.NewSealer(master)
	_, dest := cloudFixture(t)
	svc := backupcloud.NewService(sqlc.New(pool), sealer, true)
	q := sqlc.New(pool)
	pw := "x"
	user, err := q.CreateUser(ctx, sqlc.CreateUserParams{Email: "op@example.test", Name: "Operator", PasswordHash: &pw})
	if err != nil {
		t.Fatal(err)
	}
	actor := user.ID
	secret := dest.SecretAccessKey
	if _, _, err := svc.Save(ctx, actor, backupcloud.Input{Provider: dest.Provider, Endpoint: dest.Endpoint, Bucket: dest.Bucket, Region: dest.Region,
		Prefix: dest.Prefix, AccessKeyID: dest.AccessKeyID, SecretAccessKey: &secret}); err != nil {
		t.Fatal(err)
	}
	env := cloudEnv{master: master, load: databaseDestination(pool, sealer)}
	var out, errOut bytes.Buffer
	if code := runCloud(ctx, env, []string{"destination-check"}, bytes.NewReader(nil), &out, &errOut); code != 0 || out.String() != "ok can_delete=true\n" {
		t.Fatalf("check from the database: %d %q %q", code, out.String(), errOut.String())
	}
}

// BKP-UX-2 F2: the destination id the host keys its record of copies by.
func TestCloudDestinationID(t *testing.T) {
	master := bytes.Repeat([]byte{3}, 32)
	_, dest := cloudFixture(t)
	r := runCloudWith(t, master, &dest, nil, "destination-id")
	if r.code != 0 || r.stdout != "id="+backupcloud.DestinationID(dest)+"\n" {
		t.Fatalf("destination-id: %+v", r)
	}
	if strings.Contains(r.stdout, "bucket") || strings.Contains(r.stdout, dest.Endpoint) {
		t.Fatal("the id shows the destination")
	}
	if r := runCloudWith(t, master, nil, nil, "destination-id"); r.code != 3 || r.stdout != "" {
		t.Fatalf("no destination: %+v", r)
	}
	destJSON, _ := json.Marshal(dest)
	if r := runCloudWith(t, master, nil, destJSON, "destination-id", "--destination-stdin"); r.code != 0 || r.stdout != "id="+backupcloud.DestinationID(dest)+"\n" {
		t.Fatalf("destination-id from stdin: %+v", r)
	}
}

// BKP-UX-2 F7: a saved destination that no longer validates is an operation
// failure with its own reason, not a usage error.
func TestCloudSavedDestinationNoLongerValid(t *testing.T) {
	master := bytes.Repeat([]byte{3}, 32)
	_, dest := cloudFixture(t)
	dest.Endpoint = "http://10.0.0.1:9000" // http to a non-loopback host: refused
	for _, args := range [][]string{{"upload", "--name", cloudDump, "--size", "1"}, {"list"}, {"destination-id"}, {"destination-check"}} {
		r := runCloudWith(t, master, &dest, []byte("x"), args...)
		if r.code != 4 || !strings.HasSuffix(r.stderr, "reason=cloud_destination_invalid\n") || !strings.Contains(r.stderr, "save it again") {
			t.Fatalf("%v: %+v", args, r)
		}
	}
}
