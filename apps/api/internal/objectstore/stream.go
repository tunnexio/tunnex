package objectstore

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// PutOptions are what a streaming put may ask of the store.
type PutOptions struct {
	// RetainUntil, when set, writes the object with a retention the holder of
	// these credentials cannot shorten: S3 Object Lock in GOVERNANCE mode (the
	// credentials have no bypass permission), or an Azure version-level
	// immutability policy in Locked mode (an account key could remove an
	// Unlocked one). GCS has no
	// per-object retention through this API; the caller must not ask.
	RetainUntil time.Time
}

// Object is one listed object.
type Object struct {
	Key  string
	Size int64
}

// ProbeResult is what a probe learned.
type ProbeResult struct {
	// CanDelete is false when the store refused to delete the probe object
	// (least privilege, or a bucket default retention). The probe object then
	// stays under <prefix>/.tunnex-probe/.
	CanDelete bool
}

const maxResponseXML = 1 << 20

// Reason classifies an error from this package into a short code: denied,
// not_found, unreachable, too_large, invalid or failed.
func Reason(err error) string {
	var se *StatusError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &se) && (se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden):
		return "denied"
	case errors.As(err, &se) && se.Status == http.StatusNotFound:
		return "not_found"
	case errors.Is(err, ErrUnreachable), errors.Is(err, errBlockedAddress), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "unreachable"
	case errors.Is(err, ErrTooLarge):
		return "too_large"
	case errors.Is(err, ErrListTruncated):
		return "too_many"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	default:
		return "failed"
	}
}

func contentMD5(b []byte) string {
	sum := md5.Sum(b)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (s *Store) retentionHeaders(h http.Header, opts PutOptions) error {
	if opts.RetainUntil.IsZero() {
		return nil
	}
	switch s.c.Kind {
	case "s3":
		h.Set("x-amz-object-lock-mode", "GOVERNANCE")
		h.Set("x-amz-object-lock-retain-until-date", opts.RetainUntil.UTC().Format(time.RFC3339))
	case "azure":
		h.Set("x-ms-immutability-policy-until-date", opts.RetainUntil.UTC().Format(http.TimeFormat))
		h.Set("x-ms-immutability-policy-mode", "Locked")
	default:
		return ErrInvalid
	}
	return nil
}

// simple sends one bounded request and checks for 2xx. The response body (at
// most maxResponseXML bytes) is returned for the callers that parse it.
func (s *Store) simple(ctx context.Context, timeout time.Duration, method, key string, query url.Values, body []byte, extra http.Header) ([]byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := s.do(ctx, method, key, query, body, extra)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, statusError(method, resp)
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseXML+1))
	if err != nil {
		return nil, nil, ErrUnreachable
	}
	if len(out) > maxResponseXML {
		return nil, nil, ErrTooLarge
	}
	return out, resp.Header, nil
}

// PutStream writes everything r yields to key with at most one part in
// memory. Up to one part is a single PUT; more is an S3 multipart upload,
// aborted on any failure, or an Azure block blob. It returns the bytes
// written. An object of more than partSize × maxParts bytes is refused with
// ErrTooLarge before it completes.
func (s *Store) PutStream(ctx context.Context, key string, r io.Reader, opts PutOptions) (int64, error) {
	if key == "" || s.partSize <= 0 {
		return 0, ErrInvalid
	}
	buf := make([]byte, s.partSize)
	n, err := io.ReadFull(r, buf)
	last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	if err != nil && !last {
		return 0, err
	}
	if last {
		return int64(n), s.putOne(ctx, key, buf[:n], opts)
	}
	if s.c.Kind == "azure" {
		return s.putBlocks(ctx, key, r, buf, opts)
	}
	return s.putMultipart(ctx, key, r, buf, opts)
}

func (s *Store) putOne(ctx context.Context, key string, data []byte, opts PutOptions) error {
	h := http.Header{}
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-MD5", contentMD5(data))
	if s.c.Kind == "azure" {
		h.Set("x-ms-blob-type", "BlockBlob")
	}
	if err := s.retentionHeaders(h, opts); err != nil {
		return err
	}
	_, _, err := s.simple(ctx, s.partTimeout, http.MethodPut, key, nil, data, h)
	return err
}

func (s *Store) putMultipart(ctx context.Context, key string, r io.Reader, first []byte, opts PutOptions) (written int64, err error) {
	h := http.Header{}
	h.Set("Content-Type", "application/octet-stream")
	if err = s.retentionHeaders(h, opts); err != nil {
		return 0, err
	}
	body, _, err := s.simple(ctx, s.smallTimeout, http.MethodPost, key, url.Values{"uploads": {""}}, []byte{}, h)
	if err != nil {
		return 0, err
	}
	var created struct {
		UploadID string `xml:"UploadId"`
	}
	if xml.Unmarshal(body, &created) != nil || created.UploadID == "" || len(created.UploadID) > 1024 {
		return 0, &StatusError{Method: http.MethodPost, Status: http.StatusBadGateway}
	}
	uploadID := created.UploadID
	defer func() {
		if err != nil {
			// A failed upload is aborted, so no parts are left to be billed.
			abort, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.smallTimeout)
			defer cancel()
			_, _, _ = s.simple(abort, s.smallTimeout, http.MethodDelete, key, url.Values{"uploadId": {uploadID}}, nil, nil)
		}
	}()
	type part struct {
		XMLName    xml.Name `xml:"Part"`
		PartNumber int      `xml:"PartNumber"`
		ETag       string   `xml:"ETag"`
	}
	var parts []part
	buf := first
	n := len(first)
	for number := 1; n > 0; number++ {
		if number > s.maxParts {
			return written, ErrTooLarge
		}
		h := http.Header{}
		h.Set("Content-MD5", contentMD5(buf[:n]))
		_, respHeader, perr := s.simple(ctx, s.partTimeout, http.MethodPut, key, url.Values{"partNumber": {strconv.Itoa(number)}, "uploadId": {uploadID}}, buf[:n], h)
		if perr != nil {
			return written, perr
		}
		etag := respHeader.Get("ETag")
		if etag == "" || len(etag) > 256 {
			return written, &StatusError{Method: http.MethodPut, Status: http.StatusBadGateway}
		}
		parts = append(parts, part{PartNumber: number, ETag: etag})
		written += int64(n)
		var rerr error
		n, rerr = io.ReadFull(r, buf)
		if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
			return written, rerr
		}
	}
	complete, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"CompleteMultipartUpload"`
		Parts   []part
	}{Parts: parts})
	if err != nil {
		return written, ErrInvalid
	}
	body, _, err = s.simple(ctx, s.partTimeout, http.MethodPost, key, url.Values{"uploadId": {uploadID}}, complete, http.Header{"Content-Type": {"application/xml"}})
	if err != nil {
		return written, err
	}
	// S3 can answer 200 and report the failure in the body.
	if strings.Contains(string(body), "<Error>") {
		return written, &StatusError{Method: http.MethodPost, Status: http.StatusBadGateway}
	}
	return written, nil
}

func (s *Store) putBlocks(ctx context.Context, key string, r io.Reader, first []byte, opts PutOptions) (int64, error) {
	var ids []string
	var written int64
	buf := first
	n := len(first)
	for number := 1; n > 0; number++ {
		if number > s.maxParts {
			return written, ErrTooLarge
		}
		id := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("tnx-%08d", number)))
		h := http.Header{}
		h.Set("Content-MD5", contentMD5(buf[:n]))
		if _, _, err := s.simple(ctx, s.partTimeout, http.MethodPut, key, url.Values{"comp": {"block"}, "blockid": {id}}, buf[:n], h); err != nil {
			// Uncommitted blocks are discarded by the service after seven days.
			return written, err
		}
		ids = append(ids, id)
		written += int64(n)
		var err error
		n, err = io.ReadFull(r, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return written, err
		}
	}
	var list strings.Builder
	list.WriteString(`<?xml version="1.0" encoding="utf-8"?><BlockList>`)
	for _, id := range ids {
		list.WriteString("<Latest>" + id + "</Latest>")
	}
	list.WriteString("</BlockList>")
	h := http.Header{}
	h.Set("Content-Type", "application/xml")
	h.Set("x-ms-blob-content-type", "application/octet-stream")
	if err := s.retentionHeaders(h, opts); err != nil {
		return written, err
	}
	_, _, err := s.simple(ctx, s.partTimeout, http.MethodPut, key, url.Values{"comp": {"blocklist"}}, []byte(list.String()), h)
	return written, err
}

// Head reports whether key exists and its size.
func (s *Store) Head(ctx context.Context, key string) (int64, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.smallTimeout)
	defer cancel()
	resp, err := s.do(ctx, http.MethodHead, key, nil, nil, nil)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return 0, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, false, statusError(http.MethodHead, resp)
	}
	if resp.ContentLength < 0 {
		return 0, false, &StatusError{Method: http.MethodHead, Status: http.StatusBadGateway}
	}
	return resp.ContentLength, true, nil
}

type limitedBody struct {
	body   io.ReadCloser
	left   int64
	timer  *time.Timer
	idle   time.Duration
	idled  atomic.Bool
	cancel context.CancelFunc
}

func (l *limitedBody) Read(p []byte) (int, error) {
	if l.left <= 0 {
		// One more byte than allowed is the proof the object is too large.
		var one [1]byte
		if n, _ := l.body.Read(one[:]); n > 0 {
			return 0, ErrTooLarge
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.body.Read(p)
	l.timer.Reset(l.idle)
	l.left -= int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, ErrUnreachable
	}
	if l.idled.Load() {
		return n, ErrUnreachable
	}
	if errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	return n, nil
}
func (l *limitedBody) Close() error {
	l.timer.Stop()
	l.cancel()
	return l.body.Close()
}

// GetStream returns the object's content, refusing more than limit bytes. The
// caller closes it; ctx bounds the whole read, and a read that receives nothing
// for the idle timeout ends with ErrUnreachable.
func (s *Store) GetStream(ctx context.Context, key string, limit int64) (io.ReadCloser, error) {
	ctx, cancel := context.WithCancel(ctx)
	resp, err := s.do(ctx, http.MethodGet, key, nil, nil, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer cancel()
		defer resp.Body.Close()
		return nil, statusError(http.MethodGet, resp)
	}
	if resp.ContentLength > limit {
		resp.Body.Close()
		cancel()
		return nil, ErrTooLarge
	}
	l := &limitedBody{body: resp.Body, left: limit, idle: s.idleTimeout, cancel: cancel}
	l.timer = time.AfterFunc(s.idleTimeout, func() { l.idled.Store(true); cancel() })
	return l, nil
}

// Delete removes key. A missing object is not an error.
func (s *Store) Delete(ctx context.Context, key string) error {
	ctx, cancel := context.WithTimeout(ctx, s.smallTimeout)
	defer cancel()
	resp, err := s.do(ctx, http.MethodDelete, key, nil, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil
	}
	return statusError(http.MethodDelete, resp)
}

const maxListPages = 10

// List returns the objects whose key starts with prefix (at most 1000 per
// page, ten pages).
func (s *Store) List(ctx context.Context, prefix string) ([]Object, error) {
	var out []Object
	token := ""
	for page := 0; page < maxListPages; page++ {
		var q url.Values
		if s.c.Kind == "azure" {
			q = url.Values{"restype": {"container"}, "comp": {"list"}, "prefix": {prefix}, "delimiter": {"/"}, "maxresults": {"1000"}}
			if token != "" {
				q.Set("marker", token)
			}
		} else {
			q = url.Values{"list-type": {"2"}, "prefix": {prefix}, "delimiter": {"/"}, "max-keys": {"1000"}}
			if token != "" {
				q.Set("continuation-token", token)
			}
		}
		body, _, err := s.simple(ctx, s.smallTimeout, http.MethodGet, "", q, nil, nil)
		if err != nil {
			return nil, err
		}
		objects, next, err := s.parseList(body)
		if err != nil {
			return nil, err
		}
		out = append(out, objects...)
		if next == "" {
			return out, nil
		}
		token = next
	}
	return nil, ErrListTruncated
}

func (s *Store) parseList(body []byte) ([]Object, string, error) {
	var out []Object
	if s.c.Kind == "azure" {
		var r struct {
			Blobs []struct {
				Name string `xml:"Name"`
				Size int64  `xml:"Properties>Content-Length"`
			} `xml:"Blobs>Blob"`
			NextMarker string `xml:"NextMarker"`
		}
		if xml.Unmarshal(body, &r) != nil {
			return nil, "", &StatusError{Method: http.MethodGet, Status: http.StatusBadGateway}
		}
		for _, b := range r.Blobs {
			out = append(out, Object{Key: b.Name, Size: b.Size})
		}
		return out, r.NextMarker, nil
	}
	var r struct {
		Contents []struct {
			Key  string `xml:"Key"`
			Size int64  `xml:"Size"`
		} `xml:"Contents"`
		IsTruncated bool   `xml:"IsTruncated"`
		Next        string `xml:"NextContinuationToken"`
	}
	if xml.Unmarshal(body, &r) != nil || r.IsTruncated && r.Next == "" {
		return nil, "", &StatusError{Method: http.MethodGet, Status: http.StatusBadGateway}
	}
	for _, c := range r.Contents {
		out = append(out, Object{Key: c.Key, Size: c.Size})
	}
	if !r.IsTruncated {
		return out, "", nil
	}
	return out, r.Next, nil
}

// ProbeOptions say what else a probe checks.
type ProbeOptions struct {
	// RetainDays > 0 also writes an object locked for one day, as copies
	// with lock days are written. It cannot be deleted; it is named
	// <prefix>/.tunnex-probe-locked-YYYYMMDD-<random>.
	RetainDays int
	// Multipart also creates and aborts a multipart upload (S3, GCS) or
	// stages one block without committing it (Azure).
	Multipart bool
}

// Probe steps a ProbeError names.
const (
	ProbeStepLock      = "lock"
	ProbeStepMultipart = "multipart"
)

// ProbeError is a probe that wrote and read back, and then failed a check
// that copies need.
type ProbeError struct {
	Step string
	Err  error
}

func (e *ProbeError) Error() string { return "objectstore: probe " + e.Step + ": " + e.Err.Error() }
func (e *ProbeError) Unwrap() error { return e.Err }

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Probe writes a small random object, reads it back and deletes it. A delete
// the store refuses (403, 409) is not a failure: CanDelete says so. Then the
// checks opts asks for.
func (s *Store) Probe(ctx context.Context, opts ProbeOptions) (ProbeResult, error) {
	var res ProbeResult
	name, err := randomHex(16)
	if err != nil {
		return res, err
	}
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		return res, err
	}
	key := s.Key(".tunnex-probe/" + name)
	if err := s.putOne(ctx, key, data, PutOptions{}); err != nil {
		return res, err
	}
	rc, err := s.GetStream(ctx, key, int64(len(data)))
	if err != nil {
		return res, err
	}
	got, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		return res, err
	}
	if string(got) != string(data) {
		return res, ErrMismatch
	}
	err = s.Delete(ctx, key)
	var se *StatusError
	switch {
	case errors.As(err, &se) && (se.Status == http.StatusForbidden || se.Status == http.StatusConflict || se.Status == http.StatusUnauthorized):
	case err != nil:
		return res, err
	default:
		res.CanDelete = true
	}
	if opts.RetainDays > 0 {
		if s.c.Kind == "gcs" {
			return res, &ProbeError{Step: ProbeStepLock, Err: ErrInvalid}
		}
		now := s.now()
		lockedKey := s.Key(".tunnex-probe-locked-" + now.Format("20060102") + "-" + name[:8])
		if err := s.putOne(ctx, lockedKey, data, PutOptions{RetainUntil: now.Add(24 * time.Hour).Truncate(time.Second)}); err != nil {
			return res, &ProbeError{Step: ProbeStepLock, Err: err}
		}
	}
	if opts.Multipart {
		if err := s.probeMultipart(ctx, s.Key(".tunnex-probe/"+name+"-multipart")); err != nil {
			return res, &ProbeError{Step: ProbeStepMultipart, Err: err}
		}
	}
	return res, nil
}

func (s *Store) probeMultipart(ctx context.Context, key string) error {
	if s.c.Kind == "azure" {
		// A staged block that is never committed is discarded by the service.
		block := []byte("tunnex probe block")
		h := http.Header{}
		h.Set("Content-MD5", contentMD5(block))
		id := base64.StdEncoding.EncodeToString([]byte("tnx-probe-0001"))
		_, _, err := s.simple(ctx, s.smallTimeout, http.MethodPut, key, url.Values{"comp": {"block"}, "blockid": {id}}, block, h)
		return err
	}
	h := http.Header{}
	h.Set("Content-Type", "application/octet-stream")
	body, _, err := s.simple(ctx, s.smallTimeout, http.MethodPost, key, url.Values{"uploads": {""}}, []byte{}, h)
	if err != nil {
		return err
	}
	var created struct {
		UploadID string `xml:"UploadId"`
	}
	if xml.Unmarshal(body, &created) != nil || created.UploadID == "" || len(created.UploadID) > 1024 {
		return &StatusError{Method: http.MethodPost, Status: http.StatusBadGateway}
	}
	_, _, err = s.simple(ctx, s.smallTimeout, http.MethodDelete, key, url.Values{"uploadId": {created.UploadID}}, nil, nil)
	return err
}
