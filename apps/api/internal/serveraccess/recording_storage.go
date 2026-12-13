package serveraccess

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/tunnexio/tunnex/apps/api/internal/api"
	"github.com/tunnexio/tunnex/apps/api/internal/apierr"
	"github.com/tunnexio/tunnex/apps/api/internal/objectstore"
)

// Each recording keeps this encrypted destination snapshot. Credentials never
// use ambient cloud SDK/environment providers or enter the public projection.
type recordingStorageConfig struct {
	Org             uuid.UUID `json:"org_id"`
	Kind            string    `json:"kind"`
	Path            string    `json:"path,omitempty"`
	Endpoint        string    `json:"endpoint,omitempty"`
	Bucket          string    `json:"bucket,omitempty"`
	Region          string    `json:"region,omitempty"`
	Prefix          string    `json:"prefix,omitempty"`
	AccessKeyID     string    `json:"access_key_id,omitempty"`
	SecretAccessKey string    `json:"secret_access_key,omitempty"`
	AccountName     string    `json:"account_name,omitempty"`
	AccountKey      string    `json:"account_key,omitempty"`
}

type recordingStore interface {
	Put(context.Context, uuid.UUID, uuid.UUID, int, []byte) error
	Get(context.Context, uuid.UUID, uuid.UUID, int) ([]byte, error)
	Delete(context.Context, uuid.UUID, uuid.UUID, int) error
	Probe(context.Context) error
}

const recordingObjectLimit = 64 << 10

func storageUnavailable() error {
	return apierr.New(503, "recording_storage_unavailable", "Recording storage operation failed")
}
func invalidStorage() error {
	return apierr.BadRequest("invalid_recording_storage", "Invalid recording storage configuration")
}

func (s *Service) savedRecordingStorage(ctx context.Context, org uuid.UUID) (recordingStorageConfig, error) {
	c := recordingStorageConfig{Org: org, Kind: "postgres"}
	var sealed []byte
	err := s.pool.QueryRow(ctx, `SELECT recording_storage_sealed FROM server_access_settings WHERE org_id=$1`, org).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && len(sealed) == 0 {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	return s.openRecordingStorage(org, sealed)
}
func (s *Service) openRecordingStorage(org uuid.UUID, sealed []byte) (recordingStorageConfig, error) {
	c := recordingStorageConfig{Org: org, Kind: "postgres"}
	if len(sealed) == 0 {
		return c, nil
	}
	raw, err := s.sealer.Open(string(sealed))
	if err != nil {
		return c, storageUnavailable()
	}
	defer clear(raw)
	if json.Unmarshal(raw, &c) != nil || c.Org != org {
		return c, storageUnavailable()
	}
	return c, nil
}
func storageView(c recordingStorageConfig) (api.ServerAccessRecordingStorage, error) {
	var out api.ServerAccessRecordingStorage
	// Only explicitly selected nonsecret fields can reach this response.
	raw, err := json.Marshal(map[string]any{"kind": c.Kind, "path": c.Path, "endpoint": c.Endpoint, "bucket": c.Bucket, "region": c.Region, "prefix": c.Prefix, "access_key_id": c.AccessKeyID, "account_name": c.AccountName, "credentials_configured": (c.Kind == "s3" || c.Kind == "gcs") && c.SecretAccessKey != "" || c.Kind == "azure" && c.AccountKey != ""})
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	return out, err
}
func (s *Service) GetRecordingStorage(ctx context.Context, org uuid.UUID) (api.ServerAccessRecordingStorage, error) {
	var out api.ServerAccessRecordingStorage
	if err := s.available(); err != nil {
		return out, err
	}
	c, err := s.savedRecordingStorage(ctx, org)
	if err != nil {
		return out, err
	}
	return storageView(c)
}
func sameStorageDestination(a, b recordingStorageConfig) bool {
	return a.Kind == b.Kind && a.Path == b.Path && a.Endpoint == b.Endpoint && a.Bucket == b.Bucket && a.Region == b.Region && a.Prefix == b.Prefix && a.AccessKeyID == b.AccessKeyID && a.AccountName == b.AccountName
}
func mergeStorageInput(org uuid.UUID, in api.ServerAccessRecordingStorageInput, saved recordingStorageConfig) (recordingStorageConfig, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return recordingStorageConfig{}, invalidStorage()
	}
	var c recordingStorageConfig
	if json.Unmarshal(raw, &c) != nil {
		return c, invalidStorage()
	}
	c.Org = org
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	if sameStorageDestination(c, saved) {
		if v, ok := fields["secret_access_key"]; !ok || string(v) == "null" {
			c.SecretAccessKey = saved.SecretAccessKey
		}
		if v, ok := fields["account_key"]; !ok || string(v) == "null" {
			c.AccountKey = saved.AccountKey
		}
	}
	if err = validateStorage(c); err != nil {
		return c, err
	}
	return c, nil
}
func (s *Service) ConfigureRecordingStorage(ctx context.Context, org, actor uuid.UUID, in api.ServerAccessRecordingStorageInput) (api.ServerAccessRecordingStorage, error) {
	var out api.ServerAccessRecordingStorage
	if err := s.available(); err != nil {
		return out, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	// Serializes read/merge/save, so omitted credentials cannot race a destination edit.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('server_access_storage'),hashtext($1))`, org.String()); err != nil {
		return out, err
	}
	saved, err := s.savedRecordingStorage(ctx, org)
	if err != nil {
		return out, err
	}
	c, err := mergeStorageInput(org, in, saved)
	if err != nil {
		return out, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return out, err
	}
	defer clear(raw)
	sealed, err := s.sealer.Seal(raw)
	if err != nil {
		return out, err
	}
	// A valid destination is saved without pretending a probe or readiness passed.
	tag, err := tx.Exec(ctx, `UPDATE server_access_settings SET recording_storage_sealed=$2 WHERE org_id=$1`, org, []byte(sealed))
	if err != nil {
		return out, err
	}
	if tag.RowsAffected() != 1 {
		return out, missing()
	}
	if err = s.audit(ctx, tx, org, actor, "recording_storage_configured", org, map[string]any{"kind": c.Kind}); err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return out, err
	}
	return storageView(c)
}
func (s *Service) TestRecordingStorage(ctx context.Context, org, actor uuid.UUID, in api.ServerAccessRecordingStorageInput) error {
	if err := s.available(); err != nil {
		return err
	}
	saved, err := s.savedRecordingStorage(ctx, org)
	if err != nil {
		return err
	}
	c, err := mergeStorageInput(org, in, saved)
	if err != nil {
		return err
	}
	store, err := newRecordingStore(c)
	if err != nil {
		return err
	}
	if store != nil {
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if err = store.Probe(bounded); err != nil {
			return storageUnavailable()
		}
	}
	// PostgreSQL availability is checked via the same configured recording table.
	if store == nil {
		if _, err = s.pool.Exec(ctx, `SELECT 1 FROM server_access_recordings LIMIT 0`); err != nil {
			return storageUnavailable()
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = s.audit(ctx, tx, org, actor, "recording_storage_checked", org, map[string]any{"kind": c.Kind, "status": "passed"}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Service) loadRecordingStorage(ctx context.Context, org uuid.UUID, sealed []byte) (recordingStore, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := s.openRecordingStorage(org, sealed)
	if err != nil {
		return nil, err
	}
	return newRecordingStore(c)
}

// The object store, its validation, endpoint guard and signers live in
// internal/objectstore (BKP-UX-2 D1). These names keep the recording store's
// behaviour and error codes exactly as they were.

func allowInsecureStorage() bool {
	return os.Getenv("TUNNEX_SERVER_ACCESS_STORAGE_ALLOW_INSECURE") == "true"
}

func (c recordingStorageConfig) objectConfig() objectstore.Config {
	return objectstore.Config{Kind: c.Kind, Endpoint: c.Endpoint, Bucket: c.Bucket, Region: c.Region, Prefix: c.Prefix,
		AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, AccountName: c.AccountName, AccountKey: c.AccountKey}
}

func validateStorage(c recordingStorageConfig) error {
	if c.Org == uuid.Nil {
		return invalidStorage()
	}
	if !objectstore.ValidPrefix(c.Prefix) {
		return invalidStorage()
	}
	switch c.Kind {
	case "postgres":
		if c.Path != "" || c.Endpoint != "" || c.Bucket != "" || c.Region != "" || c.Prefix != "" || c.AccessKeyID != "" || c.SecretAccessKey != "" || c.AccountName != "" || c.AccountKey != "" {
			return invalidStorage()
		}
	case "filesystem":
		if !filepath.IsAbs(c.Path) || filepath.Clean(c.Path) != c.Path || c.Path == "/" || len(c.Path) > 1024 || c.Endpoint != "" || c.Bucket != "" || c.Region != "" || c.AccessKeyID != "" || c.SecretAccessKey != "" || c.AccountName != "" || c.AccountKey != "" {
			return invalidStorage()
		}
		for _, special := range []string{"/proc", "/sys", "/dev"} {
			if c.Path == special || strings.HasPrefix(c.Path, special+"/") {
				return invalidStorage()
			}
		}
	case "s3", "gcs", "azure":
		if c.Path != "" || objectstore.Validate(c.objectConfig(), allowInsecureStorage()) != nil {
			return invalidStorage()
		}
	default:
		return invalidStorage()
	}
	return nil
}
func storageEndpoint(raw string) (*url.URL, error) {
	u, err := objectstore.Endpoint(raw, allowInsecureStorage())
	if err != nil {
		return nil, invalidStorage()
	}
	return u, nil
}
func newRecordingStore(c recordingStorageConfig) (recordingStore, error) {
	if err := validateStorage(c); err != nil {
		return nil, err
	}
	if c.Kind == "postgres" {
		return nil, nil
	}
	if c.Kind == "filesystem" {
		return &filesystemRecordingStore{c: c}, nil
	}
	u, err := storageEndpoint(c.Endpoint)
	if err != nil {
		return nil, err
	}
	if c.Kind == "gcs" && c.Region == "" {
		c.Region = "auto"
	}
	return &objectRecordingStore{c: c, endpoint: u, client: recordingHTTPClient}, nil
}

// Shared, bounded transport avoids allocating a TLS pool for every captured chunk.
var recordingHTTPClient = &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
	Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	// BKP-UX-2 F8: the dial-time guard shared with backup copies.
	DialContext: (&net.Dialer{Timeout: time.Second, Control: objectstore.DialControl}).DialContext, MaxIdleConns: 8,
	MaxIdleConnsPerHost: 2, MaxConnsPerHost: 16, IdleConnTimeout: 30 * time.Second,
	ResponseHeaderTimeout: time.Second,
}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func recordingObjectKey(c recordingStorageConfig, org, id uuid.UUID, seq int) (string, error) {
	if org != c.Org || org == uuid.Nil || id == uuid.Nil || seq < 0 || seq > recordingEventLimit {
		return "", invalidStorage()
	}
	key := org.String() + "/" + id.String() + "/" + fmt.Sprintf("%06d.bin", seq)
	if c.Prefix != "" {
		key = c.Prefix + "/" + key
	}
	return key, nil
}
func storageProbe(ctx context.Context, store recordingStore, org uuid.UUID) error {
	id := uuid.New()
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		return storageUnavailable()
	}
	// A reserved sequence in a random session namespace cannot collide with capture.
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = store.Delete(cleanup, org, id, recordingEventLimit)
	}()
	if err := store.Put(ctx, org, id, recordingEventLimit, data); err != nil {
		return err
	}
	actual, err := store.Get(ctx, org, id, recordingEventLimit)
	if err != nil || !bytes.Equal(actual, data) {
		return storageUnavailable()
	}
	return store.Delete(ctx, org, id, recordingEventLimit)
}

type filesystemRecordingStore struct{ c recordingStorageConfig }

func (f *filesystemRecordingStore) Probe(ctx context.Context) error {
	return storageProbe(ctx, f, f.c.Org)
}

type objectRecordingStore struct {
	c        recordingStorageConfig
	endpoint *url.URL
	client   *http.Client
}

func (o *objectRecordingStore) request(ctx context.Context, method string, org, id uuid.UUID, seq int, data []byte) ([]byte, error) {
	key, err := recordingObjectKey(o.c, org, id, seq)
	if err != nil {
		return nil, err
	}
	return o.requestObject(ctx, method, key, data, recordingObjectLimit)
}
func (o *objectRecordingStore) requestObject(ctx context.Context, method, key string, data []byte, limit int) ([]byte, error) {
	body, err := objectstore.New(o.c.objectConfig(), o.endpoint, objectstore.WithClient(o.client)).Request(ctx, method, key, data, limit)
	if errors.Is(err, objectstore.ErrInvalid) && method == http.MethodPut && (len(data) == 0 || len(data) > limit) {
		return nil, invalidStorage()
	}
	if err != nil {
		return nil, storageUnavailable()
	}
	return body, nil
}
func (o *objectRecordingStore) Put(ctx context.Context, org, id uuid.UUID, seq int, data []byte) error {
	_, err := o.request(ctx, http.MethodPut, org, id, seq, data)
	return err
}
func (o *objectRecordingStore) Get(ctx context.Context, org, id uuid.UUID, seq int) ([]byte, error) {
	return o.request(ctx, http.MethodGet, org, id, seq, nil)
}
func (o *objectRecordingStore) Delete(ctx context.Context, org, id uuid.UUID, seq int) error {
	_, err := o.request(ctx, http.MethodDelete, org, id, seq, nil)
	return err
}
func (o *objectRecordingStore) Probe(ctx context.Context) error { return storageProbe(ctx, o, o.c.Org) }

func signS3(req *http.Request, c recordingStorageConfig, payload []byte, now time.Time) {
	objectstore.SignS3(req, c.objectConfig(), payload, now)
}

func signAzure(req *http.Request, c recordingStorageConfig, now time.Time) error {
	if err := objectstore.SignAzure(req, c.objectConfig(), now); err != nil {
		return invalidStorage()
	}
	return nil
}
