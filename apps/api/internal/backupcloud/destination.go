package backupcloud

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/tunnexio/tunnex/apps/api/internal/objectstore"
)

// BKP-UX-2 D3. The destination is one deployment setting, sealed with the
// master key. Secrets are write-only: they are never returned, logged or put
// in an audit row, and a secret left out of a change is kept only when the
// destination it was typed for is unchanged.

// SettingKey is the system_settings key of the sealed destination.
const SettingKey = "backup_destination"

// Providers.
const (
	ProviderS3    = "s3"
	ProviderGCS   = "gcs"
	ProviderAzure = "azure"
	ProviderNone  = "none"
)

const (
	MaxLockDays    = 365
	MaxKeepInCloud = 365
	// maxDestinationBytes bounds a destination document (setting or file).
	maxDestinationBytes = 16 << 10
)

// Destination is the whole setting.
type Destination struct {
	Provider        string `json:"provider"`
	Endpoint        string `json:"endpoint"`
	Bucket          string `json:"bucket"`
	Region          string `json:"region,omitempty"`
	Prefix          string `json:"prefix,omitempty"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	AccountName     string `json:"account_name,omitempty"`
	AccountKey      string `json:"account_key,omitempty"`
	LockDays        int    `json:"lock_days,omitempty"`
	KeepInCloud     int    `json:"keep_in_cloud,omitempty"`
}

// Clear zeroes the secrets in place.
func (d *Destination) Clear() {
	d.SecretAccessKey, d.AccountKey = "", ""
}

// CredentialsConfigured reports whether the provider's secret is set.
func (d Destination) CredentialsConfigured() bool {
	if d.Provider == ProviderAzure {
		return d.AccountKey != ""
	}
	return d.SecretAccessKey != ""
}

// FieldError names the field a destination is refused for, and what to do.
// It never carries a value.
type FieldError struct {
	Field   string
	Message string
}

func (e *FieldError) Error() string { return e.Message }

var (
	awsRegion  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	azureAcct  = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	azureCont  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	bucketRule = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// AllowInsecureLoopback is the operator's switch for an http:// endpoint on
// this machine (tests, a local MinIO). It is the backup copy of the recording
// store's switch and admits nothing but a loopback host.
func AllowInsecureLoopback() bool {
	return os.Getenv("TUNNEX_BACKUP_STORAGE_ALLOW_INSECURE") == "true"
}

// Validate checks every field and says which one is wrong and how to fix it.
func (d Destination) Validate(allowInsecure bool) error {
	switch d.Provider {
	case ProviderS3, ProviderGCS, ProviderAzure:
	default:
		return &FieldError{"provider", "Choose Amazon S3 (or an S3-compatible service), Google Cloud Storage or Azure Blob Storage."}
	}
	if _, err := objectstore.Endpoint(d.Endpoint, allowInsecure); err != nil {
		return &FieldError{"endpoint", "Enter the https:// address of the storage service, for example https://s3.eu-west-1.amazonaws.com, without a path, query or credentials. Link-local and multicast addresses are refused."}
	}
	if d.Provider == ProviderAzure {
		if !azureCont.MatchString(d.Bucket) || strings.Contains(d.Bucket, "--") {
			return &FieldError{"bucket", "Enter the container name: 3 to 63 lowercase letters, digits and single dashes, starting and ending with a letter or digit."}
		}
	} else if !bucketRule.MatchString(d.Bucket) || !objectstore.ValidSegment(d.Bucket) {
		return &FieldError{"bucket", "Enter the bucket name: letters, digits, dots, dashes and underscores, at most 128 characters."}
	}
	if !objectstore.ValidPrefix(d.Prefix) {
		return &FieldError{"prefix", "The prefix is optional. Use letters, digits, dots, dashes and underscores, in parts separated by /, with no / at the start or end."}
	}
	switch d.Provider {
	case ProviderS3, ProviderGCS:
		if d.Provider == ProviderS3 && !awsRegion.MatchString(d.Region) || d.Provider == ProviderGCS && d.Region != "" && !awsRegion.MatchString(d.Region) {
			return &FieldError{"region", "Enter the bucket's region, for example eu-west-1 (for an S3-compatible service, the region it expects, often us-east-1)."}
		}
		if d.AccessKeyID == "" || len(d.AccessKeyID) > 256 || strings.ContainsAny(d.AccessKeyID, "\r\n\t /,") {
			return &FieldError{"access_key_id", "Enter the access key id of the credentials Tunnex uses for this bucket."}
		}
		if d.SecretAccessKey == "" || len(d.SecretAccessKey) > 4096 {
			return &FieldError{"secret_access_key", "Enter the secret access key of these credentials."}
		}
		if d.AccountName != "" || d.AccountKey != "" {
			return &FieldError{"account_name", "An account name and account key are for Azure Blob Storage only."}
		}
	case ProviderAzure:
		if !azureAcct.MatchString(d.AccountName) {
			return &FieldError{"account_name", "Enter the storage account name: 3 to 24 lowercase letters and digits."}
		}
		key, err := base64.StdEncoding.DecodeString(d.AccountKey)
		ok := err == nil && len(key) >= 16 && len(key) <= 128
		clear(key)
		if !ok {
			return &FieldError{"account_key", "Enter one of the storage account's access keys, as the Azure portal shows it."}
		}
		if d.Region != "" || d.AccessKeyID != "" || d.SecretAccessKey != "" {
			return &FieldError{"region", "A region and access keys are for Amazon S3 and Google Cloud Storage only."}
		}
	}
	if d.LockDays < 0 || d.LockDays > MaxLockDays {
		return &FieldError{"lock_days", "Lock days is 0 (off) or a number of days up to 365."}
	}
	if d.LockDays > 0 && d.Provider == ProviderGCS {
		return &FieldError{"lock_days", "Google Cloud Storage cannot lock each copy through this connection. Set lock days to 0 and give the bucket a retention policy instead (see the backup guide)."}
	}
	if d.KeepInCloud < 0 || d.KeepInCloud > MaxKeepInCloud {
		return &FieldError{"keep_in_cloud", "Keep in the cloud is 0 (keep every copy) or a number from 1 to 365."}
	}
	if objectstore.Validate(d.objectConfig(), allowInsecure) != nil {
		return &FieldError{"endpoint", "The destination is not valid. Check every field and try again."}
	}
	return nil
}

func (d Destination) objectConfig() objectstore.Config {
	return objectstore.Config{Kind: d.Provider, Endpoint: d.Endpoint, Bucket: d.Bucket, Region: d.Region, Prefix: d.Prefix,
		AccessKeyID: d.AccessKeyID, SecretAccessKey: d.SecretAccessKey, AccountName: d.AccountName, AccountKey: d.AccountKey}
}

// SameDestination reports whether a and b point at the same place with the
// same identity: the condition for keeping a stored secret.
func SameDestination(a, b Destination) bool {
	return a.Provider == b.Provider && a.Endpoint == b.Endpoint && a.Bucket == b.Bucket && a.Region == b.Region &&
		a.Prefix == b.Prefix && a.AccessKeyID == b.AccessKeyID && a.AccountName == b.AccountName
}

// Input is a change from the console. A nil secret is "not typed".
type Input struct {
	Provider        string
	Endpoint        string
	Bucket          string
	Region          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey *string
	AccountName     string
	AccountKey      *string
	LockDays        int
	KeepInCloud     int
}

// Merge builds the destination a change asks for. A secret that was not typed
// is taken from saved only when the destination is the same.
func Merge(in Input, saved Destination, haveSaved bool) Destination {
	d := Destination{Provider: in.Provider, Endpoint: strings.TrimSpace(in.Endpoint), Bucket: strings.TrimSpace(in.Bucket),
		Region: strings.TrimSpace(in.Region), Prefix: strings.TrimSpace(in.Prefix), AccessKeyID: strings.TrimSpace(in.AccessKeyID),
		AccountName: strings.TrimSpace(in.AccountName), LockDays: in.LockDays, KeepInCloud: in.KeepInCloud}
	if in.SecretAccessKey != nil {
		d.SecretAccessKey = *in.SecretAccessKey
	}
	if in.AccountKey != nil {
		d.AccountKey = *in.AccountKey
	}
	// Raising lock days is treated as a change of destination: the secret
	// must be typed again (BKP-UX-2 F1). Lowering needs nothing.
	if haveSaved && SameDestination(d, saved) && d.LockDays <= saved.LockDays {
		if in.SecretAccessKey == nil {
			d.SecretAccessKey = saved.SecretAccessKey
		}
		if in.AccountKey == nil {
			d.AccountKey = saved.AccountKey
		}
	}
	return d
}

// raiseNeedsSecret refuses a change that raises lock days on the saved
// destination without its secret typed again, with a sentence that says why.
func raiseNeedsSecret(in Input, saved Destination, haveSaved bool) error {
	if !haveSaved || in.LockDays <= saved.LockDays {
		return nil
	}
	d := Merge(in, saved, haveSaved)
	if !SameDestination(d, saved) {
		return nil
	}
	const why = "Raising lock days makes every new copy impossible to delete for longer. Type the secret again to confirm it."
	if in.Provider == ProviderAzure && in.AccountKey == nil {
		return &FieldError{"account_key", why}
	}
	if in.Provider != ProviderAzure && in.SecretAccessKey == nil {
		return &FieldError{"secret_access_key", why}
	}
	return nil
}

// DestinationID names where copies go: provider, endpoint, bucket and prefix,
// hashed. It holds no credential and no option, and the host keeps it only in
// its root-owned record of copies, so a new destination starts a new record
// (BKP-UX-2 F2).
func DestinationID(d Destination) string {
	sum := sha256.Sum256([]byte("tunnex backup destination v1\x00" + d.Provider + "|" + d.Endpoint + "|" + d.Bucket + "|" + d.Prefix))
	return hex.EncodeToString(sum[:16])
}

var errDestinationFile = errors.New("the destination file is not a JSON destination: it must hold provider, endpoint, bucket and the credentials, as in the backup guide")

// ParseDestination reads a destination document (the host's destination file,
// passed on standard input). It is bounded, strict about unknown fields and
// validated. Errors never echo the document.
func ParseDestination(r io.Reader, allowInsecure bool) (Destination, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxDestinationBytes+1))
	defer clear(raw)
	if err != nil || len(raw) == 0 || len(raw) > maxDestinationBytes {
		return Destination{}, errDestinationFile
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var d Destination
	if dec.Decode(&d) != nil || dec.More() {
		return Destination{}, errDestinationFile
	}
	if err := d.Validate(allowInsecure); err != nil {
		return Destination{}, err
	}
	return d, nil
}

// Sealer is the master-key sealer.
type Sealer interface {
	Seal(plaintext []byte) (string, error)
	Open(encoded string) ([]byte, error)
}

var errUnreadableSetting = errors.New("the backup destination setting cannot be opened with this server's master key")

// SealDestination seals d for the setting.
func SealDestination(s Sealer, d Destination) (string, error) {
	raw, err := json.Marshal(d)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	return s.Seal(raw)
}

// OpenDestination opens a sealed setting.
func OpenDestination(s Sealer, sealed string) (Destination, error) {
	raw, err := s.Open(sealed)
	if err != nil {
		return Destination{}, errUnreadableSetting
	}
	defer clear(raw)
	var d Destination
	if json.Unmarshal(raw, &d) != nil {
		return Destination{}, errUnreadableSetting
	}
	return d, nil
}
