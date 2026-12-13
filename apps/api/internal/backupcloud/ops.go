package backupcloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/backup"
	"github.com/tunnexio/tunnex/apps/api/internal/objectstore"
)

// BKP-UX-2 D5. The operations backupctl runs for the host.

// Reason codes (D5). A host and a console that do not know one say "the copy failed".
const (
	ReasonDenied      = "cloud_denied"
	ReasonNotFound    = "cloud_not_found"
	ReasonUnreachable = "cloud_unreachable"
	ReasonTooLarge    = "cloud_too_large"
	ReasonIntegrity   = "cloud_integrity_failed"
	ReasonKeyMismatch = "cloud_key_mismatch"
	ReasonFailed      = "cloud_failed"
	// The saved destination no longer passes validation (BKP-UX-2 F7).
	ReasonDestinationInvalid = "cloud_destination_invalid"
	// More objects under the prefix than a listing reads (F12).
	ReasonTooManyObjects = "cloud_too_many_objects"
	// A connection test's own findings (F5).
	ReasonLockUnavailable = "cloud_lock_unavailable"
	ReasonMultipartDenied = "cloud_multipart_denied"
)

// ReasonCode classifies an error of this package or of objectstore.
func ReasonCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrKeyMismatch):
		return ReasonKeyMismatch
	case errors.As(err, new(*FieldError)):
		return ReasonDestinationInvalid
	case errors.Is(err, ErrIntegrity), errors.Is(err, objectstore.ErrMismatch), errors.Is(err, errSizeMismatch):
		return ReasonIntegrity
	}
	var probe *objectstore.ProbeError
	if errors.As(err, &probe) {
		if probe.Step == objectstore.ProbeStepLock {
			return ReasonLockUnavailable
		}
		if objectstore.Reason(probe.Err) == "denied" {
			return ReasonMultipartDenied
		}
	}
	switch objectstore.Reason(err) {
	case "too_many":
		return ReasonTooManyObjects
	case "denied":
		return ReasonDenied
	case "not_found":
		return ReasonNotFound
	case "unreachable":
		return ReasonUnreachable
	case "too_large":
		return ReasonTooLarge
	}
	return ReasonFailed
}

const (
	// MaxPlainBytes is the largest backup file copied: what 10 000 parts of
	// 16 MiB hold, less the encryption overhead.
	MaxPlainBytes    = int64(objectstore.DefaultPartSize)*objectstore.DefaultMaxParts - int64(objectstore.DefaultMaxParts)*tagSize*16 - int64(headerSize)
	maxManifestBytes = 64 << 10
	// MaxListed is the most backups List returns.
	MaxListed = 200
)

var errSizeMismatch = errors.New("backupcloud: the file is not the size the host said")

// objects is what the operations need of a store: objectstore.Store, or a
// fake in tests.
type objects interface {
	Key(name string) string
	Prefix() string
	PutStream(ctx context.Context, key string, r io.Reader, opts objectstore.PutOptions) (int64, error)
	GetStream(ctx context.Context, key string, limit int64) (io.ReadCloser, error)
	Head(ctx context.Context, key string) (int64, bool, error)
	List(ctx context.Context, prefix string) ([]objectstore.Object, error)
	Delete(ctx context.Context, key string) error
	Probe(ctx context.Context, opts objectstore.ProbeOptions) (objectstore.ProbeResult, error)
}

// Client runs the operations against one destination with one master key.
type Client struct {
	obj      objects
	master   []byte
	lockDays int
	keep     int
	now      func() time.Time
}

// NewClient opens the destination. master is the 32-byte master key.
func NewClient(d Destination, master []byte, allowInsecure bool) (*Client, error) {
	if err := d.Validate(allowInsecure); err != nil {
		return nil, err
	}
	store, err := objectstore.Open(d.objectConfig(), allowInsecure)
	if err != nil {
		return nil, err
	}
	return newClient(store, d, master), nil
}

func newClient(obj objects, d Destination, master []byte) *Client {
	return &Client{obj: obj, master: master, lockDays: d.LockDays, keep: d.KeepInCloud, now: func() time.Time { return time.Now().UTC() }}
}

func (c *Client) key(name string) string { return c.obj.Key(objectName(name)) }

// exactReader yields exactly size bytes of r, and fails instead of ending
// early or late, so a short or long stream never completes an upload.
type exactReader struct {
	r    io.Reader
	left int64
}

func (e *exactReader) Read(p []byte) (int, error) {
	if e.left == 0 {
		var one [1]byte
		if n, _ := io.ReadFull(e.r, one[:]); n > 0 {
			return 0, errSizeMismatch
		}
		return 0, io.EOF
	}
	if int64(len(p)) > e.left {
		p = p[:e.left]
	}
	n, err := e.r.Read(p)
	e.left -= int64(n)
	if errors.Is(err, io.EOF) && e.left > 0 {
		return n, errSizeMismatch
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return n, err
}

// Upload encrypts r (exactly size bytes) and writes it as name. An object of
// exactly the expected encrypted size already there is the same backup copied
// before, and is not written again: a retention policy refuses overwrites.
// After writing, the object's size is checked.
func (c *Client) Upload(ctx context.Context, name string, size int64, r io.Reader) (already bool, err error) {
	if !ValidName(name) || size < 0 {
		return false, objectstore.ErrInvalid
	}
	if size > MaxPlainBytes || strings.HasSuffix(name, ".manifest.json") && size > maxManifestBytes {
		return false, objectstore.ErrTooLarge
	}
	key, want := c.key(name), EncryptedSize(size)
	// S3 answers 403 instead of 404 for a missing object when the credentials
	// may not list it. That is "not there yet": the write that follows says
	// whether the credentials are really refused.
	if got, found, err := c.obj.Head(ctx, key); err != nil && objectstore.Reason(err) != "denied" {
		return false, err
	} else if err == nil && found && got == want {
		return true, nil
	}
	opts := objectstore.PutOptions{}
	if c.lockDays > 0 {
		opts.RetainUntil = c.now().Add(time.Duration(c.lockDays) * 24 * time.Hour).Truncate(time.Second)
	}
	pr, pw := io.Pipe()
	go func() {
		_, err := Encrypt(pw, &exactReader{r: r, left: size}, c.master, name)
		_ = pw.CloseWithError(err)
	}()
	written, err := c.obj.PutStream(ctx, key, pr, opts)
	_ = pr.CloseWithError(errors.New("upload ended"))
	if err != nil {
		if errors.Is(err, errSizeMismatch) {
			return false, errSizeMismatch
		}
		return false, err
	}
	if written != want {
		return false, errSizeMismatch
	}
	got, found, err := c.obj.Head(ctx, key)
	if err != nil {
		return false, err
	}
	if !found || got != want {
		return false, objectstore.ErrMismatch
	}
	return false, nil
}

func (c *Client) openObject(ctx context.Context, name string, limit int64) (io.ReadCloser, io.Reader, error) {
	body, err := c.obj.GetStream(ctx, c.key(name), EncryptedSize(limit))
	if err != nil {
		return nil, nil, err
	}
	return body, Decrypt(body, c.master, name), nil
}

// Manifest fetches and reads the manifest of a dump.
func (c *Client) Manifest(ctx context.Context, dump string) (backup.Manifest, []byte, error) {
	body, plain, err := c.openObject(ctx, ManifestOf(dump), maxManifestBytes)
	if err != nil {
		return backup.Manifest{}, nil, err
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(plain, maxManifestBytes+1))
	if err != nil {
		return backup.Manifest{}, nil, err
	}
	if len(raw) > maxManifestBytes {
		return backup.Manifest{}, nil, objectstore.ErrTooLarge
	}
	m, err := backup.Read(bytes.NewReader(raw))
	if err != nil {
		return backup.Manifest{}, nil, ErrIntegrity
	}
	return m, raw, nil
}

// Fetch writes the decrypted copy of name to w. A manifest is written whole
// after it decrypted and parsed. A dump is checked against its manifest's
// SHA256 while it streams; on a mismatch the caller must discard what it got.
func (c *Client) Fetch(ctx context.Context, name string, w io.Writer) error {
	if !ValidName(name) {
		return objectstore.ErrInvalid
	}
	if strings.HasSuffix(name, ".manifest.json") {
		_, raw, err := c.Manifest(ctx, strings.TrimSuffix(name, ".manifest.json")+".dump")
		if err != nil {
			return err
		}
		_, err = w.Write(raw)
		return err
	}
	m, _, err := c.Manifest(ctx, name)
	if err != nil {
		return err
	}
	if m.DumpSHA256 == "" {
		// Every manifest the host writes since BKP-UX-1 is bound to its dump.
		return ErrIntegrity
	}
	body, plain, err := c.openObject(ctx, name, MaxPlainBytes)
	if err != nil {
		return err
	}
	defer body.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), plain); err != nil {
		// Only the decryption says a copy is damaged or another key's (F6).
		// A dropped connection, an idle read or the size limit stay what they are.
		if errors.Is(err, ErrKeyMismatch) || errors.Is(err, ErrIntegrity) || errors.Is(err, objectstore.ErrTooLarge) || errors.Is(err, objectstore.ErrUnreachable) {
			return err
		}
		return fmt.Errorf("%w: %v", objectstore.ErrUnreachable, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != m.DumpSHA256 {
		return ErrIntegrity
	}
	return nil
}

func (c *Client) listPrefix() string {
	if c.obj.Prefix() == "" {
		return ""
	}
	return c.obj.Prefix() + "/"
}

// List returns the dumps whose dump and manifest are both in the destination,
// newest first, at most MaxListed.
func (c *Client) List(ctx context.Context) ([]string, error) {
	all, err := c.obj.List(ctx, c.listPrefix())
	if err != nil {
		return nil, err
	}
	present := map[string]bool{}
	for _, o := range all {
		rest := strings.TrimPrefix(o.Key, c.listPrefix())
		if strings.Contains(rest, "/") || !strings.HasSuffix(rest, ".enc") || o.Size <= int64(headerSize) {
			continue
		}
		if name := strings.TrimSuffix(rest, ".enc"); ValidName(name) {
			present[name] = true
		}
	}
	var dumps []string
	for name := range present {
		if IsDump(name) && present[ManifestOf(name)] {
			dumps = append(dumps, name)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dumps)))
	if len(dumps) > MaxListed {
		dumps = dumps[:MaxListed]
	}
	return dumps, nil
}

// Prune applies keep-in-cloud (D10) to the scheduled backups this server
// copied (uploaded, from the host's record). The newest keep are kept; older
// ones are deleted, dump and manifest. A delete the store refuses (a locked
// copy, or no delete permission) is not an error: the name is reported kept.
func (c *Client) Prune(ctx context.Context, uploaded []string) (deleted, kept []string, err error) {
	if c.keep <= 0 {
		return nil, nil, nil
	}
	seen := map[string]bool{}
	var names []string
	for _, n := range uploaded {
		if IsScheduled(n) && !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if len(names) <= c.keep {
		return nil, nil, nil
	}
	for _, name := range names[c.keep:] {
		refused := false
		for _, file := range []string{name, ManifestOf(name)} {
			if derr := c.obj.Delete(ctx, c.key(file)); derr != nil {
				if r := objectstore.Reason(derr); r == "denied" || isConflict(derr) {
					refused = true
					continue
				}
				return deleted, kept, derr
			}
		}
		if refused {
			kept = append(kept, name)
		} else {
			deleted = append(deleted, name)
		}
	}
	return deleted, kept, nil
}

func isConflict(err error) bool {
	var se *objectstore.StatusError
	return errors.As(err, &se) && (se.Status == 409 || se.Status == 412)
}

// Check runs the store's probe (D1), with a locked write when lock days are
// set and a multipart check, as copies need (F5).
func (c *Client) Check(ctx context.Context) (objectstore.ProbeResult, error) {
	return c.obj.Probe(ctx, probeOptions(Destination{LockDays: c.lockDays}))
}

func probeOptions(d Destination) objectstore.ProbeOptions {
	opts := objectstore.ProbeOptions{Multipart: true}
	if d.LockDays > 0 {
		opts.RetainDays = 1
	}
	return opts
}
