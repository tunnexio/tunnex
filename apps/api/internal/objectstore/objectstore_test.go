package objectstore

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSignS3PublishedAWSVector(t *testing.T) {
	// AWS's published GET Object /test.txt, range bytes=0-9, 20130524 vector.
	req, _ := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	SignS3(req, Config{Region: "us-east-1", AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}, nil, now)
	if !strings.HasSuffix(req.Header.Get("Authorization"), "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") {
		t.Fatal("signature differs from published AWS vector")
	}
}

// S3 refuses an x-amz-* header that is not signed, so Object Lock headers and
// Content-MD5 must be in SignedHeaders. A request without them signs as before.
func TestSignS3SignsEveryAmzHeaderAndContentMD5(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPut, "https://example.test/b/k", nil)
	req.Header.Set("x-amz-object-lock-mode", "GOVERNANCE")
	req.Header.Set("X-Amz-Object-Lock-Retain-Until-Date", "2030-01-01T00:00:00Z")
	req.Header.Set("Content-MD5", "abc")
	SignS3(req, Config{Region: "us-east-1", AccessKeyID: "id", SecretAccessKey: "secret"}, []byte("x"), time.Now())
	auth := req.Header.Get("Authorization")
	if !strings.Contains(auth, "SignedHeaders=content-md5;host;x-amz-content-sha256;x-amz-date;x-amz-object-lock-mode;x-amz-object-lock-retain-until-date,") {
		t.Fatalf("headers not signed: %s", auth)
	}
	if strings.Contains(auth, "secret") {
		t.Fatal("secret in header")
	}
}

func TestAzureCanonicalContractVector(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPut, "https://testaccount.blob.core.windows.net/container/example.bin", bytes.NewReader([]byte("data")))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("x-ms-blob-type", "BlockBlob")
	c := Config{AccountName: "testaccount", AccountKey: base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))}
	if err := SignAzure(req, c, time.Date(2015, 6, 26, 23, 39, 12, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Authorization") != "SharedKey testaccount:dpqsJogShNjXx/W9anf1wgo/dAK9ux2V2PWkQJR38mM=" {
		t.Fatal("Azure signature differs from the canonical contract vector")
	}
}

func TestEndpointGuard(t *testing.T) {
	for _, raw := range []string{"", "ftp://x.test", "http://s3.example.test", "https://user:pw@x.test", "https://x.test/?a=1", "https://x.test/#f",
		"https://169.254.169.254", "https://[fe80::1]", "https://0.0.0.0", "https://224.0.0.1", "https://x.test/a/../b", "https://x.test/a%2Fb", "http://127.0.0.1:9000"} {
		if _, err := Endpoint(raw, false); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted", raw)
		}
	}
	for _, raw := range []string{"https://s3.eu-west-1.amazonaws.com", "https://storage.googleapis.com", "https://acct.blob.core.windows.net", "https://minio.internal.test:9000/base"} {
		if _, err := Endpoint(raw, false); err != nil {
			t.Errorf("%q refused", raw)
		}
	}
	if _, err := Endpoint("http://127.0.0.1:9000", true); err != nil {
		t.Error("loopback http refused with the flag")
	}
	if _, err := Endpoint("http://10.0.0.5:9000", true); err == nil {
		t.Error("non-loopback http accepted with the flag")
	}
}

func TestValidate(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	good := []Config{
		{Kind: "s3", Endpoint: "https://s3.us-east-1.amazonaws.com", Bucket: "b", Region: "us-east-1", AccessKeyID: "AKIA", SecretAccessKey: "s"},
		{Kind: "gcs", Endpoint: "https://storage.googleapis.com", Bucket: "b", AccessKeyID: "GOOG", SecretAccessKey: "s", Prefix: "a/b"},
		{Kind: "azure", Endpoint: "https://acct.blob.core.windows.net", Bucket: "backups", AccountName: "acct", AccountKey: key},
	}
	for _, c := range good {
		if err := Validate(c, false); err != nil {
			t.Errorf("%s refused: %v", c.Kind, err)
		}
	}
	bad := []Config{
		{Kind: "postgres"},
		{Kind: "s3", Endpoint: "https://s3.test", Bucket: "b", Region: "us-east-1", AccessKeyID: "AK IA", SecretAccessKey: "s"},
		{Kind: "s3", Endpoint: "https://s3.test", Bucket: "b", Region: "", AccessKeyID: "AKIA", SecretAccessKey: "s"},
		{Kind: "s3", Endpoint: "https://s3.test", Bucket: "..", Region: "r", AccessKeyID: "AKIA", SecretAccessKey: "s"},
		{Kind: "s3", Endpoint: "https://s3.test", Bucket: "b", Region: "r", AccessKeyID: "AKIA", SecretAccessKey: "s", Prefix: "/a"},
		{Kind: "s3", Endpoint: "https://s3.test", Bucket: "b", Region: "r", AccessKeyID: "AKIA", SecretAccessKey: "s", Prefix: "a/../b"},
		{Kind: "azure", Endpoint: "https://a.test", Bucket: "Upper", AccountName: "acct", AccountKey: key},
		{Kind: "azure", Endpoint: "https://a.test", Bucket: "backups", AccountName: "acct", AccountKey: "not base64"},
	}
	for i, c := range bad {
		if err := Validate(c, false); !errors.Is(err, ErrInvalid) {
			t.Errorf("bad config %d accepted", i)
		}
	}
}

// fakeS3 is a path-style S3 endpoint: single PUT, multipart, HEAD, GET, list v2
// with pagination, DELETE. It checks the payload digest, Content-MD5 on every
// write, and that every x-amz-* header is signed.
type fakeS3 struct {
	mu        sync.Mutex
	objects   map[string][]byte
	headers   map[string]http.Header
	uploads   map[string]map[int][]byte
	uploadHdr map[string]http.Header
	aborted   int
	parts     int
	failPart  int
	deny      map[string]int
	problems  []string
	pageSize  int
	// denyLocked answers a write that carries Object Lock headers (bucket without Object Lock).
	denyLocked          int
	denyCreateMultipart int
}

func newFakeS3() *fakeS3 {
	return &fakeS3{objects: map[string][]byte{}, headers: map[string]http.Header{}, uploads: map[string]map[int][]byte{}, uploadHdr: map[string]http.Header{}, deny: map[string]int{}, pageSize: 1000}
}

func (f *fakeS3) problem(format string, args ...any) {
	f.problems = append(f.problems, fmt.Sprintf(format, args...))
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=fixture/") || strings.Contains(auth, "fixture-secret") {
		f.problem("bad authorization %q", auth)
		w.WriteHeader(403)
		return
	}
	signed := auth[strings.Index(auth, "SignedHeaders=")+len("SignedHeaders="):]
	signed = signed[:strings.Index(signed, ",")]
	for name := range r.Header {
		lower := strings.ToLower(name)
		if (strings.HasPrefix(lower, "x-amz-") || lower == "content-md5") && !strings.Contains(";"+signed+";", ";"+lower+";") {
			f.problem("unsigned header %s", lower)
		}
	}
	sum := sha256.Sum256(body)
	if r.Header.Get("x-amz-content-sha256") != hex.EncodeToString(sum[:]) {
		f.problem("payload digest mismatch on %s %s", r.Method, r.URL)
	}
	if code := f.deny[r.Method]; code != 0 {
		w.WriteHeader(code)
		_, _ = w.Write([]byte("<Error><Message>fixture-secret detail</Message></Error>"))
		return
	}
	q := r.URL.Query()
	key := r.URL.Path
	writeMD5 := func() bool {
		m := md5.Sum(body)
		if r.Header.Get("Content-MD5") != base64.StdEncoding.EncodeToString(m[:]) {
			f.problem("Content-MD5 missing or wrong on %s %s", r.Method, r.URL)
			w.WriteHeader(400)
			return false
		}
		return true
	}
	switch {
	case r.Method == http.MethodGet && q.Get("list-type") == "2":
		prefix := q.Get("prefix")
		var keys []string
		bucket := strings.TrimSuffix(r.URL.Path, "/")
		for k := range f.objects {
			if strings.HasPrefix(k, bucket+"/"+prefix) {
				keys = append(keys, strings.TrimPrefix(k, bucket+"/"))
			}
		}
		sort.Strings(keys)
		start := 0
		if token := q.Get("continuation-token"); token != "" {
			start, _ = strconv.Atoi(token)
		}
		end := start + f.pageSize
		truncated := end < len(keys)
		if !truncated {
			end = len(keys)
		}
		var out strings.Builder
		out.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>`)
		for _, k := range keys[start:end] {
			fmt.Fprintf(&out, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", k, len(f.objects[bucket+"/"+k]))
		}
		fmt.Fprintf(&out, "<IsTruncated>%t</IsTruncated>", truncated)
		if truncated {
			fmt.Fprintf(&out, "<NextContinuationToken>%d</NextContinuationToken>", end)
		}
		out.WriteString("</ListBucketResult>")
		_, _ = w.Write([]byte(out.String()))
	case r.Method == http.MethodPost && q.Has("uploads") && f.denyCreateMultipart != 0:
		w.WriteHeader(f.denyCreateMultipart)
	case r.Method == http.MethodPut && f.denyLocked != 0 && r.Header.Get("x-amz-object-lock-mode") != "":
		w.WriteHeader(f.denyLocked)
	case r.Method == http.MethodPost && q.Has("uploads"):
		id := fmt.Sprintf("upload-%d", len(f.uploads)+1)
		f.uploads[id] = map[int][]byte{}
		f.uploadHdr[id] = r.Header.Clone()
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>", id)
	case r.Method == http.MethodPut && q.Get("uploadId") != "":
		parts, ok := f.uploads[q.Get("uploadId")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		if !writeMD5() {
			return
		}
		f.parts++
		if f.failPart != 0 && f.parts == f.failPart {
			w.WriteHeader(500)
			return
		}
		n, _ := strconv.Atoi(q.Get("partNumber"))
		parts[n] = bytes.Clone(body)
		w.Header().Set("ETag", fmt.Sprintf(`"etag-%d"`, n))
	case r.Method == http.MethodPost && q.Get("uploadId") != "":
		parts, ok := f.uploads[q.Get("uploadId")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		var complete struct {
			Parts []struct {
				PartNumber int
				ETag       string
			} `xml:"Part"`
		}
		if err := xml.Unmarshal(body, &complete); err != nil || len(complete.Parts) != len(parts) {
			f.problem("bad complete body")
			w.WriteHeader(400)
			return
		}
		var all []byte
		for i, p := range complete.Parts {
			if p.PartNumber != i+1 || p.ETag != fmt.Sprintf(`"etag-%d"`, i+1) {
				f.problem("parts out of order")
			}
			all = append(all, parts[p.PartNumber]...)
		}
		f.objects[key] = all
		f.headers[key] = f.uploadHdr[q.Get("uploadId")]
		delete(f.uploads, q.Get("uploadId"))
		_, _ = w.Write([]byte("<CompleteMultipartUploadResult/>"))
	case r.Method == http.MethodDelete && q.Get("uploadId") != "":
		f.aborted++
		delete(f.uploads, q.Get("uploadId"))
		w.WriteHeader(204)
	case r.Method == http.MethodPut:
		if !writeMD5() {
			return
		}
		f.objects[key] = bytes.Clone(body)
		f.headers[key] = r.Header.Clone()
	case r.Method == http.MethodHead:
		data, ok := f.objects[key]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	case r.Method == http.MethodGet:
		data, ok := f.objects[key]
		if !ok {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write(data)
	case r.Method == http.MethodDelete:
		if _, ok := f.objects[key]; !ok {
			w.WriteHeader(404)
			return
		}
		delete(f.objects, key)
		w.WriteHeader(204)
	default:
		w.WriteHeader(400)
	}
}

func s3Store(t *testing.T, f http.Handler, opts ...Option) (*Store, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	c := Config{Kind: "s3", Endpoint: server.URL, Bucket: "backups", Region: "us-east-1", Prefix: "tunnex", AccessKeyID: "fixture", SecretAccessKey: "fixture-secret"}
	s, err := Open(c, true, append([]Option{WithClient(server.Client())}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return s, server
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func TestPutStreamSmallObjectIsOnePutWithLock(t *testing.T) {
	f := newFakeS3()
	s, _ := s3Store(t, f, WithPartSize(64))
	until := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	n, err := s.PutStream(context.Background(), "tunnex/a.enc", bytes.NewReader(pattern(10)), PutOptions{RetainUntil: until})
	if err != nil || n != 10 {
		t.Fatalf("put: %d %v", n, err)
	}
	h := f.headers["/backups/tunnex/a.enc"]
	if h.Get("x-amz-object-lock-mode") != "GOVERNANCE" || h.Get("x-amz-object-lock-retain-until-date") != "2030-01-02T03:04:05Z" {
		t.Fatalf("lock headers: %v", h)
	}
	if len(f.problems) > 0 || len(f.uploads) != 0 {
		t.Fatalf("problems: %v", f.problems)
	}
}

func TestPutStreamMultipartInOrderWithMD5AndLock(t *testing.T) {
	f := newFakeS3()
	s, _ := s3Store(t, f, WithPartSize(1000))
	data := pattern(4321)
	until := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	// A reader that hands out a few bytes at a time: parts are filled, not short.
	n, err := s.PutStream(context.Background(), "tunnex/big.enc", io.LimitReader(&slowReader{data: data}, int64(len(data))), PutOptions{RetainUntil: until})
	if err != nil || n != int64(len(data)) {
		t.Fatalf("put: %d %v", n, err)
	}
	if !bytes.Equal(f.objects["/backups/tunnex/big.enc"], data) {
		t.Fatal("object differs")
	}
	if f.parts != 5 {
		t.Fatalf("parts = %d, want 5", f.parts)
	}
	if f.headers["/backups/tunnex/big.enc"].Get("x-amz-object-lock-mode") != "GOVERNANCE" {
		t.Fatal("lock not set on create-multipart")
	}
	if len(f.problems) > 0 {
		t.Fatalf("problems: %v", f.problems)
	}
	size, found, err := s.Head(context.Background(), "tunnex/big.enc")
	if err != nil || !found || size != int64(len(data)) {
		t.Fatalf("head: %d %v %v", size, found, err)
	}
	rc, err := s.GetStream(context.Background(), "tunnex/big.enc", int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	rc.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("get: %v", err)
	}
	// A limit below the object's size is refused, not truncated silently.
	rc, err = s.GetStream(context.Background(), "tunnex/big.enc", 100)
	if err == nil {
		_, err = io.ReadAll(rc)
		rc.Close()
	}
	if err == nil {
		t.Fatal("oversized object read")
	}
}

type slowReader struct {
	data []byte
	off  int
}

func (r *slowReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), 7)], r.data[r.off:])
	r.off += n
	return n, nil
}

type failingReader struct{ n int }

func (r *failingReader) Read(p []byte) (int, error) {
	if r.n <= 0 {
		return 0, errors.New("source broke")
	}
	k := min(len(p), r.n)
	r.n -= k
	return k, nil
}

func TestPutStreamFailureAbortsMultipart(t *testing.T) {
	f := newFakeS3()
	f.failPart = 2
	s, _ := s3Store(t, f, WithPartSize(100))
	if _, err := s.PutStream(context.Background(), "tunnex/x.enc", bytes.NewReader(pattern(350)), PutOptions{}); err == nil {
		t.Fatal("failed part accepted")
	}
	if f.aborted != 1 || len(f.objects) != 0 {
		t.Fatalf("aborted=%d objects=%d", f.aborted, len(f.objects))
	}
	f2 := newFakeS3()
	s2, _ := s3Store(t, f2, WithPartSize(100))
	if _, err := s2.PutStream(context.Background(), "tunnex/y.enc", &failingReader{n: 250}, PutOptions{}); err == nil {
		t.Fatal("broken source accepted")
	}
	if f2.aborted != 1 || len(f2.objects) != 0 {
		t.Fatalf("broken source: aborted=%d objects=%d", f2.aborted, len(f2.objects))
	}
}

func TestPutStreamRefusesMoreThanTheMaximumSize(t *testing.T) {
	f := newFakeS3()
	s, _ := s3Store(t, f, WithPartSize(10), WithMaxParts(3))
	if _, err := s.PutStream(context.Background(), "tunnex/z.enc", bytes.NewReader(pattern(31)), PutOptions{}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if f.aborted != 1 || len(f.objects) != 0 {
		t.Fatal("oversize upload left an object")
	}
}

func TestListPagesAndDelete(t *testing.T) {
	f := newFakeS3()
	f.pageSize = 2
	s, _ := s3Store(t, f)
	for i := 0; i < 5; i++ {
		f.objects[fmt.Sprintf("/backups/tunnex/o%d.enc", i)] = pattern(i + 1)
	}
	f.objects["/backups/other/x"] = []byte("x")
	objects, err := s.List(context.Background(), "tunnex/")
	if err != nil || len(objects) != 5 {
		t.Fatalf("list: %v %v", objects, err)
	}
	if objects[3].Key != "tunnex/o3.enc" || objects[3].Size != 4 {
		t.Fatalf("object 3: %+v", objects[3])
	}
	if err := s.Delete(context.Background(), "tunnex/o1.enc"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(context.Background(), "tunnex/missing.enc"); err != nil {
		t.Fatal("missing object delete refused")
	}
	if _, found, err := s.Head(context.Background(), "tunnex/o1.enc"); err != nil || found {
		t.Fatal("deleted object still there")
	}
}

func TestErrorsCarryStatusAndNoProviderText(t *testing.T) {
	for _, code := range []int{401, 403, 404, 409, 500} {
		f := newFakeS3()
		f.deny[http.MethodPut] = code
		s, _ := s3Store(t, f)
		_, err := s.PutStream(context.Background(), "tunnex/a.enc", bytes.NewReader([]byte("x")), PutOptions{})
		var se *StatusError
		if !errors.As(err, &se) || se.Status != code {
			t.Fatalf("%d: err = %v", code, err)
		}
		if strings.Contains(err.Error(), "fixture-secret") {
			t.Fatal("provider text in error")
		}
	}
}

func TestRedirectIsNeverFollowed(t *testing.T) {
	var leaked int
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked++ }))
	defer destination.Close()
	s, _ := s3Store(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	s.client = DefaultClient()
	if _, err := s.PutStream(context.Background(), "tunnex/a.enc", bytes.NewReader([]byte("x")), PutOptions{}); err == nil {
		t.Fatal("redirect accepted")
	}
	if leaked != 0 {
		t.Fatal("authenticated request followed a redirect")
	}
}

func TestProbe(t *testing.T) {
	f := newFakeS3()
	s, _ := s3Store(t, f)
	res, err := s.Probe(context.Background(), ProbeOptions{})
	if err != nil || !res.CanDelete {
		t.Fatalf("probe: %+v %v", res, err)
	}
	if len(f.objects) != 0 {
		t.Fatal("probe object left behind")
	}
	// Least privilege: no delete permission. The probe passes and says so.
	f2 := newFakeS3()
	f2.deny[http.MethodDelete] = 403
	s2, _ := s3Store(t, f2)
	res, err = s2.Probe(context.Background(), ProbeOptions{})
	if err != nil || res.CanDelete {
		t.Fatalf("probe without delete: %+v %v", res, err)
	}
	for k := range f2.objects {
		if !strings.HasPrefix(k, "/backups/tunnex/.tunnex-probe/") {
			t.Fatalf("probe wrote outside its prefix: %s", k)
		}
	}
	f3 := newFakeS3()
	f3.deny[http.MethodPut] = 403
	s3, _ := s3Store(t, f3)
	if _, err = s3.Probe(context.Background(), ProbeOptions{}); err == nil {
		t.Fatal("refused write passed the probe")
	}
}

// fakeAzure accepts Put Blob, Put Block, Put Block List, Get, Head, list and Delete.
type fakeAzure struct {
	mu       sync.Mutex
	blobs    map[string][]byte
	headers  map[string]http.Header
	blocks   map[string]map[string][]byte
	problems []string
}

func (f *fakeAzure) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "SharedKey acct:") {
		f.problems = append(f.problems, "bad auth")
		w.WriteHeader(403)
		return
	}
	q := r.URL.Query()
	key := r.URL.Path
	switch {
	case r.Method == http.MethodPut && q.Get("comp") == "block":
		if f.blocks[key] == nil {
			f.blocks[key] = map[string][]byte{}
		}
		m := md5.Sum(body)
		if r.Header.Get("Content-MD5") != base64.StdEncoding.EncodeToString(m[:]) {
			f.problems = append(f.problems, "block md5")
		}
		f.blocks[key][q.Get("blockid")] = bytes.Clone(body)
		w.WriteHeader(201)
	case r.Method == http.MethodPut && q.Get("comp") == "blocklist":
		var list struct {
			Latest []string `xml:"Latest"`
		}
		if err := xml.Unmarshal(body, &list); err != nil {
			w.WriteHeader(400)
			return
		}
		var all []byte
		for _, id := range list.Latest {
			all = append(all, f.blocks[key][id]...)
		}
		f.blobs[key] = all
		f.headers[key] = r.Header.Clone()
		w.WriteHeader(201)
	case r.Method == http.MethodPut:
		if r.Header.Get("x-ms-blob-type") != "BlockBlob" {
			f.problems = append(f.problems, "blob type")
		}
		f.blobs[key] = bytes.Clone(body)
		f.headers[key] = r.Header.Clone()
		w.WriteHeader(201)
	case r.Method == http.MethodGet && q.Get("comp") == "list":
		var out strings.Builder
		out.WriteString("<EnumerationResults><Blobs>")
		var keys []string
		for k := range f.blobs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			name := strings.TrimPrefix(k, "/backups/")
			if strings.HasPrefix(name, q.Get("prefix")) {
				fmt.Fprintf(&out, "<Blob><Name>%s</Name><Properties><Content-Length>%d</Content-Length></Properties></Blob>", name, len(f.blobs[k]))
			}
		}
		out.WriteString("</Blobs><NextMarker/></EnumerationResults>")
		_, _ = w.Write([]byte(out.String()))
	case r.Method == http.MethodHead:
		data, ok := f.blobs[key]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	case r.Method == http.MethodGet:
		data, ok := f.blobs[key]
		if !ok {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write(data)
	case r.Method == http.MethodDelete:
		delete(f.blobs, key)
		w.WriteHeader(202)
	}
}

func TestAzureBlocksAndImmutability(t *testing.T) {
	f := &fakeAzure{blobs: map[string][]byte{}, headers: map[string]http.Header{}, blocks: map[string]map[string][]byte{}}
	server := httptest.NewServer(f)
	defer server.Close()
	c := Config{Kind: "azure", Endpoint: server.URL, Bucket: "backups", Prefix: "tunnex", AccountName: "acct", AccountKey: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	s, err := Open(c, true, WithClient(server.Client()), WithPartSize(100))
	if err != nil {
		t.Fatal(err)
	}
	until := time.Date(2031, 5, 6, 7, 8, 9, 0, time.UTC)
	data := pattern(350)
	if _, err := s.PutStream(context.Background(), "tunnex/big.enc", bytes.NewReader(data), PutOptions{RetainUntil: until}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.blobs["/backups/tunnex/big.enc"], data) {
		t.Fatal("blob differs")
	}
	h := f.headers["/backups/tunnex/big.enc"]
	if h.Get("x-ms-immutability-policy-mode") != "Locked" || h.Get("x-ms-immutability-policy-until-date") != until.Format(http.TimeFormat) {
		t.Fatalf("immutability headers: %v", h)
	}
	if _, err := s.PutStream(context.Background(), "tunnex/small.enc", bytes.NewReader([]byte("abc")), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	objects, err := s.List(context.Background(), "tunnex/")
	if err != nil || len(objects) != 2 || objects[0].Size != 350 {
		t.Fatalf("list: %+v %v", objects, err)
	}
	if len(f.problems) > 0 {
		t.Fatalf("problems: %v", f.problems)
	}
}

func TestRequestKeepsTheRecordingContract(t *testing.T) {
	f := newFakeS3()
	s, _ := s3Store(t, f)
	if _, err := s.Request(context.Background(), http.MethodPut, "k", nil, 10); !errors.Is(err, ErrInvalid) {
		t.Fatal("empty put accepted")
	}
	if _, err := s.Request(context.Background(), http.MethodPut, "k", make([]byte, 11), 10); !errors.Is(err, ErrInvalid) {
		t.Fatal("oversize put accepted")
	}
	if _, err := s.Request(context.Background(), http.MethodDelete, "missing", nil, 10); err != nil {
		t.Fatal("missing delete refused")
	}
	u, _ := url.Parse("http://x")
	_ = u
}

// BKP-UX-2 F8: the dial-time guard. Shared by backups and the recording store.
func TestDialControlRefusesMetadataLinkLocalAndMulticast(t *testing.T) {
	for _, addr := range []string{"169.254.169.254:80", "169.254.1.1:443", "[fe80::1]:443", "0.0.0.0:443", "[::]:443", "224.0.0.1:443",
		"[ff02::1]:443", "[fd00:ec2::254]:80", "[::ffff:169.254.169.254]:80"} {
		if err := DialControl("tcp", addr, nil); err == nil {
			t.Errorf("%s allowed", addr)
		}
	}
	// What the recording archive allows today keeps working: loopback and private ranges.
	for _, addr := range []string{"127.0.0.1:9000", "[::1]:9000", "10.0.0.5:443", "192.168.1.10:443", "52.95.110.1:443"} {
		if err := DialControl("tcp", addr, nil); err != nil {
			t.Errorf("%s refused: %v", addr, err)
		}
	}
	// End to end: a name that resolved to the metadata address is refused at dial time.
	c := DefaultClient()
	started := time.Now()
	if _, err := c.Get("http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatal("dialled the metadata address")
	}
	if time.Since(started) > 2*time.Second {
		t.Fatal("refusal was not immediate")
	}
}

// BKP-UX-2 F5: with lock days the probe writes a locked object and checks multipart.
func TestProbeWithLockAndMultipart(t *testing.T) {
	f := newFakeS3()
	s, _ := s3Store(t, f)
	res, err := s.Probe(context.Background(), ProbeOptions{RetainDays: 1, Multipart: true})
	if err != nil || !res.CanDelete {
		t.Fatalf("probe: %+v %v", res, err)
	}
	var locked string
	for k, h := range f.headers {
		if strings.Contains(k, "/.tunnex-probe-locked-") {
			locked = k
			if h.Get("x-amz-object-lock-mode") != "GOVERNANCE" {
				t.Fatal("locked probe written without a lock")
			}
		}
	}
	if locked == "" || !strings.HasPrefix(locked, "/backups/tunnex/.tunnex-probe-locked-") {
		t.Fatalf("no locked probe object: %v", f.objects)
	}
	if f.aborted != 1 || len(f.uploads) != 0 {
		t.Fatalf("multipart not created and aborted: aborted=%d", f.aborted)
	}
	// Object Lock not enabled: S3 answers 400 to a locked write.
	f2 := newFakeS3()
	f2.denyLocked = 400
	s2, _ := s3Store(t, f2)
	_, err = s2.Probe(context.Background(), ProbeOptions{RetainDays: 1})
	var pe *ProbeError
	if !errors.As(err, &pe) || pe.Step != ProbeStepLock {
		t.Fatalf("lock refusal: %v", err)
	}
	// No multipart permission.
	f3 := newFakeS3()
	f3.denyCreateMultipart = 403
	s3, _ := s3Store(t, f3)
	_, err = s3.Probe(context.Background(), ProbeOptions{Multipart: true})
	if !errors.As(err, &pe) || pe.Step != ProbeStepMultipart || Reason(err) != "denied" {
		t.Fatalf("multipart refusal: %v", err)
	}
}

// BKP-UX-2 F10: a read that stops sending is ended, not waited on forever.
func TestGetStreamIdleTimeout(t *testing.T) {
	stall := make(chan struct{})
	defer close(stall)
	s, _ := s3Store(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("first bytes"))
		w.(http.Flusher).Flush()
		<-stall
	}), WithIdleTimeout(150*time.Millisecond))
	rc, err := s.GetStream(context.Background(), "tunnex/x.enc", 1000)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err = io.ReadAll(rc)
	rc.Close()
	if !errors.Is(err, ErrUnreachable) || time.Since(started) > 3*time.Second {
		t.Fatalf("idle read: %v after %v", err, time.Since(started))
	}
}

// BKP-UX-2 F12: listing uses a delimiter, and too many pages has its own error.
func TestListDelimiterAndTooManyPages(t *testing.T) {
	var sawDelimiter bool
	f := newFakeS3()
	f.pageSize = 1
	for i := 0; i < 12; i++ {
		f.objects[fmt.Sprintf("/backups/tunnex/o%02d.enc", i)] = []byte("x")
	}
	s, _ := s3Store(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("delimiter") == "/" {
			sawDelimiter = true
		}
		f.ServeHTTP(w, r)
	}))
	if _, err := s.List(context.Background(), "tunnex/"); !errors.Is(err, ErrListTruncated) || Reason(err) != "too_many" {
		t.Fatalf("12 pages: %v", err)
	}
	if !sawDelimiter {
		t.Fatal("no delimiter")
	}
}
