package backupcloud

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/objectstore"
)

const (
	s3Secret    = "S3-SECRET-never-shown-0123456789"
	azureSecret = "QVpVUkUtU0VDUkVULW5ldmVyLXNob3duLTAxMjM0NTY3"
)

func s3Dest() Destination {
	return Destination{Provider: ProviderS3, Endpoint: "https://s3.eu-west-1.amazonaws.com", Bucket: "acme-backups", Region: "eu-west-1",
		Prefix: "tunnex/prod", AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: s3Secret}
}

func TestValidateNamesTheField(t *testing.T) {
	azureKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	good := []Destination{
		s3Dest(),
		{Provider: ProviderGCS, Endpoint: "https://storage.googleapis.com", Bucket: "acme", AccessKeyID: "GOOG1E", SecretAccessKey: "s"},
		{Provider: ProviderAzure, Endpoint: "https://acme.blob.core.windows.net", Bucket: "tunnex-backups", AccountName: "acme", AccountKey: azureKey, LockDays: 30},
	}
	for _, d := range good {
		if err := d.Validate(false); err != nil {
			t.Errorf("%s refused: %v", d.Provider, err)
		}
	}
	mod := func(f func(*Destination)) Destination { d := s3Dest(); f(&d); return d }
	cases := map[string]Destination{
		"provider":          mod(func(d *Destination) { d.Provider = "dropbox" }),
		"endpoint":          mod(func(d *Destination) { d.Endpoint = "http://169.254.169.254" }),
		"bucket":            mod(func(d *Destination) { d.Bucket = "a b" }),
		"prefix":            mod(func(d *Destination) { d.Prefix = "/abs" }),
		"region":            mod(func(d *Destination) { d.Region = "" }),
		"access_key_id":     mod(func(d *Destination) { d.AccessKeyID = "" }),
		"secret_access_key": mod(func(d *Destination) { d.SecretAccessKey = "" }),
		"lock_days":         mod(func(d *Destination) { d.LockDays = 366 }),
		"keep_in_cloud":     mod(func(d *Destination) { d.KeepInCloud = -1 }),
	}
	gcsLock := good[1]
	gcsLock.LockDays = 7
	cases["lock_days "] = gcsLock
	azureBad := good[2]
	azureBad.AccountKey = "not-a-key"
	cases["account_key"] = azureBad
	for want, d := range cases {
		err := d.Validate(false)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != strings.TrimSpace(want) {
			t.Errorf("%s: %v", want, err)
			continue
		}
		if strings.Contains(fe.Message, s3Secret) || strings.Contains(fe.Message, d.Endpoint) && d.Endpoint != "" {
			t.Errorf("%s: the message echoes a value", want)
		}
	}
	if !strings.Contains(gcsLock.Validate(false).Error(), "retention policy") {
		t.Error("GCS lock refusal does not say what to do")
	}
}

func TestMergeKeepsASecretOnlyForTheSameDestination(t *testing.T) {
	saved := s3Dest()
	in := Input{Provider: ProviderS3, Endpoint: saved.Endpoint, Bucket: saved.Bucket, Region: saved.Region, Prefix: saved.Prefix, AccessKeyID: saved.AccessKeyID, KeepInCloud: 7}
	if d := Merge(in, saved, true); d.SecretAccessKey != s3Secret || d.KeepInCloud != 7 {
		t.Fatal("secret not kept for the same destination")
	}
	// F1: raising lock days does not carry the stored secret.
	raised := in
	raised.LockDays = 7
	if d := Merge(raised, saved, true); d.SecretAccessKey != "" {
		t.Fatal("the stored secret followed a raise of lock days")
	}
	for name, change := range map[string]func(*Input){
		"endpoint": func(i *Input) { i.Endpoint = "https://attacker.example.test" },
		"bucket":   func(i *Input) { i.Bucket = "other" },
		"prefix":   func(i *Input) { i.Prefix = "else" },
		"region":   func(i *Input) { i.Region = "us-east-1" },
		"key id":   func(i *Input) { i.AccessKeyID = "AKIAOTHER" },
		"provider": func(i *Input) { i.Provider = ProviderGCS },
	} {
		changed := in
		change(&changed)
		if d := Merge(changed, saved, true); d.SecretAccessKey != "" {
			t.Errorf("%s changed and the stored secret followed it", name)
		}
	}
	typed := "new-secret"
	in.SecretAccessKey = &typed
	if d := Merge(in, saved, true); d.SecretAccessKey != typed {
		t.Fatal("a typed secret did not replace the stored one")
	}
}

func TestParseDestinationIsStrictAndQuiet(t *testing.T) {
	good, _ := json.Marshal(s3Dest())
	if d, err := ParseDestination(strings.NewReader(string(good)), false); err != nil || d.Bucket != "acme-backups" {
		t.Fatalf("good file: %v", err)
	}
	for name, doc := range map[string]string{
		"empty":         "",
		"not json":      "provider=s3",
		"unknown field": `{"provider":"s3","extra":1}`,
		"two documents": string(good) + string(good),
		"too large":     `{"provider":"s3","prefix":"` + strings.Repeat("a", 17<<10) + `"}`,
	} {
		_, err := ParseDestination(strings.NewReader(doc), false)
		if err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), s3Secret) {
			t.Errorf("%s: error echoes the document", name)
		}
	}
	bad := s3Dest()
	bad.Endpoint = "http://10.0.0.1"
	raw, _ := json.Marshal(bad)
	if _, err := ParseDestination(strings.NewReader(string(raw)), false); err == nil || strings.Contains(err.Error(), s3Secret) {
		t.Fatal("invalid destination accepted, or echoed")
	}
}

// fakeSettings is system_settings and audit_logs in memory.
type fakeSettings struct {
	value  string
	have   bool
	audits []sqlc.InsertAuditLogParams
	saves  []sqlc.SetBackupDestinationParams
	clears []sqlc.ClearBackupDestinationParams
}

func (f *fakeSettings) GetSystemSetting(_ context.Context, key string) (string, error) {
	if key != SettingKey || !f.have {
		return "", pgx.ErrNoRows
	}
	return f.value, nil
}
func (f *fakeSettings) SetBackupDestination(_ context.Context, arg sqlc.SetBackupDestinationParams) (int64, error) {
	f.value, f.have = arg.Sealed, true
	f.saves = append(f.saves, arg)
	return 1, nil
}
func (f *fakeSettings) ClearBackupDestination(_ context.Context, arg sqlc.ClearBackupDestinationParams) (int64, error) {
	f.clears = append(f.clears, arg)
	had := f.have
	f.value, f.have = "", false
	if had {
		return 1, nil
	}
	return 0, nil
}
func (f *fakeSettings) InsertAuditLog(_ context.Context, arg sqlc.InsertAuditLogParams) (sqlc.AuditLog, error) {
	f.audits = append(f.audits, arg)
	return sqlc.AuditLog{}, nil
}

type probeStore struct {
	memStore
	res objectstore.ProbeResult
	err error
}

func (p *probeStore) Probe(context.Context, objectstore.ProbeOptions) (objectstore.ProbeResult, error) {
	return p.res, p.err
}

func TestServiceSavesSealedAndAuditsWithoutSecrets(t *testing.T) {
	sealer, _ := crypto.NewSealer(testKey(8))
	f := &fakeSettings{}
	s := NewService(f, sealer, false)
	actor := uuid.New()
	d := s3Dest()
	secret := d.SecretAccessKey
	in := Input{Provider: d.Provider, Endpoint: d.Endpoint, Bucket: d.Bucket, Region: d.Region, Prefix: d.Prefix, AccessKeyID: d.AccessKeyID, SecretAccessKey: &secret, KeepInCloud: 14}
	if _, _, err := s.Save(context.Background(), actor, in); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.value, secret) || strings.Contains(f.value, "acme-backups") {
		t.Fatal("the setting is not sealed")
	}
	loaded, have, err := s.Load(context.Background())
	if err != nil || !have || loaded.SecretAccessKey != secret || loaded.KeepInCloud != 14 {
		t.Fatalf("load: %v %v", have, err)
	}
	var meta map[string]any
	_ = json.Unmarshal(f.saves[0].Metadata, &meta)
	if meta["provider"] != "s3" || meta["previous_provider"] != "" || meta["credentials_replaced"] != true || meta["keep_in_cloud"] != float64(14) {
		t.Fatalf("metadata %v", meta)
	}
	for _, leak := range []string{secret, d.Endpoint, d.Bucket, d.AccessKeyID, d.Prefix} {
		if strings.Contains(string(f.saves[0].Metadata), leak) {
			t.Fatalf("audit metadata holds %q", leak)
		}
	}
	// A second save without the secret keeps it (same destination) and says so.
	in.SecretAccessKey = nil
	in.KeepInCloud = 30
	if _, _, err := s.Save(context.Background(), actor, in); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(f.saves[1].Metadata, &meta)
	if meta["credentials_replaced"] != false || meta["previous_provider"] != "s3" {
		t.Fatalf("metadata %v", meta)
	}
	// A new bucket without the secret is refused: credentials never follow a new destination.
	in.Bucket = "elsewhere"
	var fe *FieldError
	if _, _, err := s.Save(context.Background(), actor, in); !errors.As(err, &fe) || fe.Field != "secret_access_key" {
		t.Fatalf("new bucket without secret: %v", err)
	}
	if _, _, err := s.Save(context.Background(), actor, Input{Provider: ProviderNone}); err != nil {
		t.Fatal(err)
	}
	if _, have, _ := s.Load(context.Background()); have {
		t.Fatal("removed destination still there")
	}
	_ = json.Unmarshal(f.clears[0].Metadata, &meta)
	if meta["provider"] != "none" || meta["previous_provider"] != "s3" {
		t.Fatalf("clear metadata %v", meta)
	}
}

func TestUnreadableSettingIsReplacedNotReused(t *testing.T) {
	sealer, _ := crypto.NewSealer(testKey(8))
	other, _ := crypto.NewSealer(testKey(9))
	f := &fakeSettings{}
	sealed, _ := SealDestination(other, s3Dest())
	f.value, f.have = sealed, true
	s := NewService(f, sealer, false)
	if _, _, err := s.Load(context.Background()); !errors.Is(err, ErrUnreadable) {
		t.Fatalf("load: %v", err)
	}
	d := s3Dest()
	in := Input{Provider: d.Provider, Endpoint: d.Endpoint, Bucket: d.Bucket, Region: d.Region, Prefix: d.Prefix, AccessKeyID: d.AccessKeyID}
	if _, _, err := s.Save(context.Background(), uuid.New(), in); err == nil {
		t.Fatal("a secret was reused from a setting this key cannot open")
	}
	secret := "typed"
	in.SecretAccessKey = &secret
	if _, _, err := s.Save(context.Background(), uuid.New(), in); err != nil {
		t.Fatalf("replacing an unreadable setting: %v", err)
	}
}

func TestServiceTestAuditsBothOutcomes(t *testing.T) {
	sealer, _ := crypto.NewSealer(testKey(8))
	f := &fakeSettings{}
	s := NewService(f, sealer, false)
	probe := &probeStore{res: objectstore.ProbeResult{CanDelete: false}}
	s.open = func(Destination) (objects, error) { return probe, nil }
	d := s3Dest()
	secret := d.SecretAccessKey
	in := Input{Provider: d.Provider, Endpoint: d.Endpoint, Bucket: d.Bucket, Region: d.Region, AccessKeyID: d.AccessKeyID, SecretAccessKey: &secret}
	res, err := s.Test(context.Background(), uuid.New(), in)
	if err != nil || res.CanDelete {
		t.Fatalf("test: %+v %v", res, err)
	}
	probe.err = &objectstore.StatusError{Method: "PUT", Status: 403}
	if _, err := s.Test(context.Background(), uuid.New(), in); ReasonCode(err) != ReasonDenied {
		t.Fatalf("denied: %v", err)
	}
	if len(f.audits) != 2 || f.audits[0].Action != AuditDestinationTested {
		t.Fatalf("audits %d", len(f.audits))
	}
	var meta map[string]any
	_ = json.Unmarshal(f.audits[1].Metadata, &meta)
	if meta["result"] != "failed" || meta["reason_code"] != ReasonDenied {
		t.Fatalf("metadata %v", meta)
	}
	for _, a := range f.audits {
		if strings.Contains(string(a.Metadata), secret) || strings.Contains(string(a.Metadata), d.Bucket) {
			t.Fatal("test audit holds a value")
		}
	}
	if f.have {
		t.Fatal("a test saved the destination")
	}
	// Invalid input is refused before any request and without an audit row.
	in.Endpoint = "http://169.254.169.254"
	if _, err := s.Test(context.Background(), uuid.New(), in); err == nil || len(f.audits) != 2 {
		t.Fatal("invalid destination probed")
	}
}

// BKP-UX-2 F1: raising lock days is an identity change: the secret is typed again.
func TestRaisingLockDaysNeedsTheSecret(t *testing.T) {
	sealer, _ := crypto.NewSealer(testKey(8))
	f := &fakeSettings{}
	s := NewService(f, sealer, false)
	d := s3Dest()
	secret := d.SecretAccessKey
	in := Input{Provider: d.Provider, Endpoint: d.Endpoint, Bucket: d.Bucket, Region: d.Region, Prefix: d.Prefix, AccessKeyID: d.AccessKeyID, SecretAccessKey: &secret, LockDays: 7}
	if _, _, err := s.Save(context.Background(), uuid.New(), in); err != nil {
		t.Fatal(err)
	}
	in.SecretAccessKey = nil
	in.LockDays = 30
	var fe *FieldError
	if _, _, err := s.Save(context.Background(), uuid.New(), in); !errors.As(err, &fe) || fe.Field != "secret_access_key" || !strings.Contains(fe.Message, "lock") {
		t.Fatalf("raise without secret: %v", err)
	}
	if _, err := s.Test(context.Background(), uuid.New(), in); !errors.As(err, &fe) || fe.Field != "secret_access_key" {
		t.Fatalf("test with a raise and no secret: %v", err)
	}
	// Lowering, or keeping, needs nothing extra.
	in.LockDays = 3
	if _, _, err := s.Save(context.Background(), uuid.New(), in); err != nil {
		t.Fatalf("lowering: %v", err)
	}
	in.LockDays = 30
	in.SecretAccessKey = &secret
	if _, _, err := s.Save(context.Background(), uuid.New(), in); err != nil {
		t.Fatalf("raising with the secret: %v", err)
	}
	// From no destination at all, lock days come with a typed secret anyway.
	if MaxLockDays != 365 {
		t.Fatal("lock days cap")
	}
}

// BKP-UX-2 F2: the destination id changes with where copies go, nothing else.
func TestDestinationID(t *testing.T) {
	base := s3Dest()
	id := DestinationID(base)
	if len(id) != 32 || strings.Contains(id, "acme") {
		t.Fatalf("id %q", id)
	}
	same := base
	same.Region, same.AccessKeyID, same.SecretAccessKey, same.LockDays, same.KeepInCloud = "us-east-1", "OTHER", "other", 30, 5
	if DestinationID(same) != id {
		t.Fatal("id changed with credentials or options")
	}
	for name, f := range map[string]func(*Destination){
		"provider": func(d *Destination) { d.Provider = ProviderGCS },
		"endpoint": func(d *Destination) { d.Endpoint = "https://minio.example.test" },
		"bucket":   func(d *Destination) { d.Bucket = "other" },
		"prefix":   func(d *Destination) { d.Prefix = "else" },
	} {
		d := base
		f(&d)
		if DestinationID(d) == id {
			t.Errorf("id did not change with %s", name)
		}
	}
}
