package backupcloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/backup"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/objectstore"
)

// memStore is an in-memory destination.
type memStore struct {
	headDenied bool
	probeOpts  objectstore.ProbeOptions
	getErr     error
	mu         sync.Mutex
	prefix     string
	objects    map[string][]byte
	retain     map[string]time.Time
	puts       int
	denyDelete map[string]int
	failPut    error
}

func newMem(prefix string) *memStore {
	return &memStore{prefix: prefix, objects: map[string][]byte{}, retain: map[string]time.Time{}, denyDelete: map[string]int{}}
}

func (m *memStore) Key(name string) string {
	if m.prefix == "" {
		return name
	}
	return m.prefix + "/" + name
}
func (m *memStore) Prefix() string { return m.prefix }
func (m *memStore) PutStream(_ context.Context, key string, r io.Reader, opts objectstore.PutOptions) (int64, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	if m.failPut != nil {
		return 0, m.failPut
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.puts++
	m.objects[key] = data
	if !opts.RetainUntil.IsZero() {
		m.retain[key] = opts.RetainUntil
	}
	return int64(len(data)), nil
}
func (m *memStore) GetStream(_ context.Context, key string, limit int64) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.objects[key]
	if !ok {
		return nil, &objectstore.StatusError{Method: "GET", Status: 404}
	}
	if int64(len(data)) > limit {
		return nil, objectstore.ErrTooLarge
	}
	if m.getErr != nil && strings.HasSuffix(key, ".dump.enc") {
		return io.NopCloser(&failAfter{data: data[:len(data)/2], err: m.getErr}), nil
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}
func (m *memStore) Head(_ context.Context, key string) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.objects[key]
	if !ok && m.headDenied {
		return 0, false, &objectstore.StatusError{Method: http.MethodHead, Status: 403}
	}
	return int64(len(data)), ok, nil
}
func (m *memStore) List(_ context.Context, prefix string) ([]objectstore.Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []objectstore.Object
	for k, v := range m.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, objectstore.Object{Key: k, Size: int64(len(v))})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}
func (m *memStore) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if code := m.denyDelete[key]; code != 0 {
		return &objectstore.StatusError{Method: http.MethodDelete, Status: code}
	}
	delete(m.objects, key)
	return nil
}
func (m *memStore) Probe(_ context.Context, opts objectstore.ProbeOptions) (objectstore.ProbeResult, error) {
	m.mu.Lock()
	m.probeOpts = opts
	m.mu.Unlock()
	return objectstore.ProbeResult{CanDelete: true}, nil
}

func manifestFor(t *testing.T, master []byte, dump []byte) []byte {
	t.Helper()
	sealer, err := crypto.NewSealer(master)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(dump)
	var buf bytes.Buffer
	if err := backup.NewManifestWithDump(sealer, 260, "scheduled", hex.EncodeToString(sum[:])).Write(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func uploadPair(t *testing.T, c *Client, name string, dump, manifest []byte) {
	t.Helper()
	if _, err := c.Upload(context.Background(), name, int64(len(dump)), bytes.NewReader(dump)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Upload(context.Background(), ManifestOf(name), int64(len(manifest)), bytes.NewReader(manifest)); err != nil {
		t.Fatal(err)
	}
}

func TestUploadFetchRoundTrip(t *testing.T) {
	master := testKey(9)
	mem := newMem("tunnex/prod")
	c := newClient(mem, Destination{LockDays: 30}, master)
	fixed := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return fixed }
	dump := bytes.Repeat([]byte("PGDMP-row "), 300000) // 3 MB: several chunks
	manifest := manifestFor(t, master, dump)
	uploadPair(t, c, dumpName, dump, manifest)
	key := "tunnex/prod/" + dumpName + ".enc"
	if bytes.Contains(mem.objects[key], []byte("PGDMP")) {
		t.Fatal("the dump reached the store unencrypted")
	}
	if bytes.Contains(mem.objects["tunnex/prod/"+ManifestOf(dumpName)+".enc"], []byte("master_key_fingerprint")) {
		t.Fatal("the manifest reached the store unencrypted")
	}
	if !mem.retain[key].Equal(fixed.Add(30 * 24 * time.Hour)) {
		t.Fatalf("lock until %v", mem.retain[key])
	}
	for k := range mem.objects {
		if strings.Contains(k, "key") || strings.Contains(k, "fingerprint") {
			t.Fatalf("unexpected object %s", k)
		}
	}
	var got bytes.Buffer
	if err := c.Fetch(context.Background(), dumpName, &got); err != nil || !bytes.Equal(got.Bytes(), dump) {
		t.Fatalf("fetch dump: %v", err)
	}
	got.Reset()
	if err := c.Fetch(context.Background(), ManifestOf(dumpName), &got); err != nil || !bytes.Equal(got.Bytes(), manifest) {
		t.Fatalf("fetch manifest: %v", err)
	}
	// The same backup again is not written again: retention refuses overwrites.
	puts := mem.puts
	already, err := c.Upload(context.Background(), dumpName, int64(len(dump)), bytes.NewReader(dump))
	if err != nil || !already || mem.puts != puts {
		t.Fatalf("second upload: already=%v err=%v puts=%d", already, err, mem.puts-puts)
	}
}

// Least privilege on S3: a missing object answers 403 to HEAD. The upload goes on.
func TestUploadTreatsAHeadRefusalAsNotThere(t *testing.T) {
	mem := newMem("")
	mem.headDenied = true
	c := newClient(mem, Destination{}, testKey(1))
	if _, err := c.Upload(context.Background(), dumpName, 3, bytes.NewReader([]byte("abc"))); err != nil {
		t.Fatal(err)
	}
	if len(mem.objects) != 1 {
		t.Fatal("not uploaded")
	}
}

func TestUploadRefusesAStreamOfTheWrongSize(t *testing.T) {
	mem := newMem("")
	c := newClient(mem, Destination{}, testKey(1))
	if _, err := c.Upload(context.Background(), dumpName, 100, bytes.NewReader(make([]byte, 99))); ReasonCode(err) != ReasonIntegrity {
		t.Fatalf("short stream: %v", err)
	}
	if _, err := c.Upload(context.Background(), dumpName, 100, bytes.NewReader(make([]byte, 101))); ReasonCode(err) != ReasonIntegrity {
		t.Fatalf("long stream: %v", err)
	}
	if len(mem.objects) != 0 {
		t.Fatal("a wrong-size stream left an object")
	}
	if _, err := c.Upload(context.Background(), "../etc/passwd", 1, bytes.NewReader([]byte("x"))); err == nil {
		t.Fatal("a name that is not a backup name was accepted")
	}
	if _, err := c.Upload(context.Background(), ManifestOf(dumpName), 1<<20, bytes.NewReader(make([]byte, 1<<20))); ReasonCode(err) != ReasonTooLarge {
		t.Fatalf("oversized manifest: %v", err)
	}
	mem.failPut = &objectstore.StatusError{Method: "PUT", Status: 403}
	if _, err := c.Upload(context.Background(), dumpName, 3, bytes.NewReader([]byte("abc"))); ReasonCode(err) != ReasonDenied {
		t.Fatalf("denied: %v", err)
	}
}

func TestFetchRefusesAWrongKeyATamperedDumpAndASwappedObject(t *testing.T) {
	master := testKey(2)
	mem := newMem("p")
	c := newClient(mem, Destination{}, master)
	dump := []byte("PGDMP-original")
	uploadPair(t, c, dumpName, dump, manifestFor(t, master, dump))

	other := newClient(mem, Destination{}, testKey(3))
	if err := other.Fetch(context.Background(), dumpName, io.Discard); ReasonCode(err) != ReasonKeyMismatch {
		t.Fatalf("wrong key: %v", err)
	}
	// Another backup's dump put in place of this one: its name is bound into the key.
	second := "tunnex-20261214T100000Z-scheduled.dump"
	otherDump := []byte("PGDMP-other")
	uploadPair(t, c, second, otherDump, manifestFor(t, master, otherDump))
	mem.objects["p/"+dumpName+".enc"] = mem.objects["p/"+second+".enc"]
	if err := c.Fetch(context.Background(), dumpName, io.Discard); err == nil {
		t.Fatal("a swapped dump was accepted")
	}
	// A dump that decrypts but is not the one its manifest names.
	mem2 := newMem("")
	c2 := newClient(mem2, Destination{}, master)
	uploadPair(t, c2, dumpName, dump, manifestFor(t, master, []byte("PGDMP-something-else")))
	if err := c2.Fetch(context.Background(), dumpName, io.Discard); ReasonCode(err) != ReasonIntegrity {
		t.Fatalf("manifest mismatch: %v", err)
	}
	if err := c2.Fetch(context.Background(), "tunnex-20200101T000000Z-manual.dump", io.Discard); ReasonCode(err) != ReasonNotFound {
		t.Fatalf("missing: %v", err)
	}
}

func TestListPairsAndOrders(t *testing.T) {
	master := testKey(4)
	mem := newMem("tunnex")
	c := newClient(mem, Destination{}, master)
	names := []string{"tunnex-20261201T020000Z-scheduled.dump", "tunnex-20261203T020000Z-scheduled.dump", "tunnex-20261202T090000Z-manual.dump"}
	for _, n := range names {
		uploadPair(t, c, n, []byte("PGDMP"), manifestFor(t, master, []byte("PGDMP")))
	}
	// A dump without its manifest is not complete; foreign and nested objects are ignored.
	if _, err := c.Upload(context.Background(), "tunnex-20261204T020000Z-scheduled.dump", 5, bytes.NewReader([]byte("PGDMP"))); err != nil {
		t.Fatal(err)
	}
	mem.objects["tunnex/notes.txt"] = []byte("x")
	mem.objects["tunnex/.tunnex-probe/abc"] = []byte("x")
	mem.objects["tunnex/sub/tunnex-20261205T020000Z-scheduled.dump.enc"] = make([]byte, 100)
	mem.objects["other/tunnex-20261206T020000Z-scheduled.dump.enc"] = make([]byte, 100)
	got, err := c.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"tunnex-20261203T020000Z-scheduled.dump", "tunnex-20261202T090000Z-manual.dump", "tunnex-20261201T020000Z-scheduled.dump"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("list = %v", got)
	}
}

func TestPruneDeletesOnlyOldScheduledCopiesThisServerMade(t *testing.T) {
	master := testKey(5)
	mem := newMem("")
	c := newClient(mem, Destination{KeepInCloud: 2}, master)
	var uploaded []string
	for _, n := range []string{"tunnex-20261201T020000Z-scheduled.dump", "tunnex-20261202T020000Z-scheduled.dump", "tunnex-20261203T020000Z-scheduled.dump",
		"tunnex-20261204T020000Z-scheduled.dump", "tunnex-20261201T090000Z-manual.dump"} {
		uploadPair(t, c, n, []byte("PGDMP"), manifestFor(t, master, []byte("PGDMP")))
		uploaded = append(uploaded, n)
	}
	// Someone else's scheduled copy in the same place, not in this server's record.
	foreign := "tunnex-20261101T020000Z-scheduled.dump"
	uploadPair(t, c, foreign, []byte("PGDMP"), manifestFor(t, master, []byte("PGDMP")))
	// One old copy is locked.
	mem.denyDelete["tunnex-20261201T020000Z-scheduled.dump.enc"] = 403
	deleted, kept, err := c.Prune(context.Background(), append(uploaded, "not-a-name", "../x"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(deleted, ",") != "tunnex-20261202T020000Z-scheduled.dump" || strings.Join(kept, ",") != "tunnex-20261201T020000Z-scheduled.dump" {
		t.Fatalf("deleted=%v kept=%v", deleted, kept)
	}
	for _, still := range []string{"tunnex-20261203T020000Z-scheduled.dump", "tunnex-20261204T020000Z-scheduled.dump", "tunnex-20261201T090000Z-manual.dump", foreign} {
		if _, ok := mem.objects[still+".enc"]; !ok {
			t.Fatalf("%s was deleted", still)
		}
	}
	if _, ok := mem.objects["tunnex-20261202T020000Z-scheduled.manifest.json.enc"]; ok {
		t.Fatal("the manifest of a pruned copy stayed")
	}
	off := newClient(mem, Destination{}, master)
	if d, k, err := off.Prune(context.Background(), uploaded); err != nil || len(d)+len(k) != 0 {
		t.Fatal("keep-in-cloud off deleted something")
	}
	mem.denyDelete["tunnex-20261203T020000Z-scheduled.dump.enc"] = 500
	c.keep = 1
	if _, _, err := c.Prune(context.Background(), uploaded); err == nil {
		t.Fatal("a delete that failed for another reason was not reported")
	}
}

func TestReasonCodes(t *testing.T) {
	cases := map[error]string{
		ErrKeyMismatch: ReasonKeyMismatch, ErrIntegrity: ReasonIntegrity, objectstore.ErrUnreachable: ReasonUnreachable,
		objectstore.ErrTooLarge: ReasonTooLarge, &objectstore.StatusError{Status: 401}: ReasonDenied,
		&objectstore.StatusError{Status: 404}: ReasonNotFound, &objectstore.StatusError{Status: 500}: ReasonFailed,
		errors.New("other"): ReasonFailed, context.DeadlineExceeded: ReasonUnreachable,
	}
	for err, want := range cases {
		if got := ReasonCode(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
}

type failAfter struct {
	data []byte
	err  error
}

func (f *failAfter) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		return 0, f.err
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

// BKP-UX-2 F6: a dropped connection or a size limit during a fetch is said as
// such, not as a damaged copy.
func TestFetchPassesNetworkAndLimitErrorsThrough(t *testing.T) {
	master := testKey(2)
	mem := newMem("")
	c := newClient(mem, Destination{}, master)
	dump := bytes.Repeat([]byte("PGDMP-row "), 300000)
	uploadPair(t, c, dumpName, dump, manifestFor(t, master, dump))
	mem.getErr = objectstore.ErrUnreachable
	if err := c.Fetch(context.Background(), dumpName, io.Discard); ReasonCode(err) != ReasonUnreachable {
		t.Fatalf("dropped connection: %v", err)
	}
	mem.getErr = objectstore.ErrTooLarge
	if err := c.Fetch(context.Background(), dumpName, io.Discard); ReasonCode(err) != ReasonTooLarge {
		t.Fatalf("over the limit: %v", err)
	}
}

// BKP-UX-2 F5: with lock days the check writes a locked probe and checks multipart.
func TestCheckAsksForLockAndMultipart(t *testing.T) {
	mem := newMem("")
	if _, err := newClient(mem, Destination{LockDays: 30}, testKey(1)).Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mem.probeOpts != (objectstore.ProbeOptions{RetainDays: 1, Multipart: true}) {
		t.Fatalf("probe options %+v", mem.probeOpts)
	}
	if _, err := newClient(mem, Destination{}, testKey(1)).Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if mem.probeOpts != (objectstore.ProbeOptions{Multipart: true}) {
		t.Fatalf("probe options without lock %+v", mem.probeOpts)
	}
}

func TestNewReasonCodes(t *testing.T) {
	cases := map[error]string{
		&objectstore.ProbeError{Step: objectstore.ProbeStepLock, Err: &objectstore.StatusError{Status: 400}}:      ReasonLockUnavailable,
		&objectstore.ProbeError{Step: objectstore.ProbeStepMultipart, Err: &objectstore.StatusError{Status: 403}}: ReasonMultipartDenied,
		objectstore.ErrListTruncated:               ReasonTooManyObjects,
		&FieldError{Field: "bucket", Message: "x"}: ReasonDestinationInvalid,
	}
	for err, want := range cases {
		if got := ReasonCode(err); got != want {
			t.Errorf("%v: %s, want %s", err, got, want)
		}
	}
}
