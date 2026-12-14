// Package objectstore is Tunnex's one client for S3 (and S3-compatible
// endpoints), Google Cloud Storage through its S3 interoperability API, and
// Azure Blob Storage. It was extracted from the Server Access recording store
// (BKP-UX-2 D1), which is still a caller, and is also used for backup copies.
//
// It never uses ambient cloud credentials, SDKs or environment providers: a
// request is signed only with the credentials in Config. Errors never carry a
// provider's response text or a credential.
package objectstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Config is one destination. Kind is s3, gcs or azure. Bucket is the Azure
// container. GCS uses HMAC keys in AccessKeyID / SecretAccessKey.
type Config struct {
	Kind            string
	Endpoint        string
	Bucket          string
	Region          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey string
	AccountName     string
	AccountKey      string
}

var (
	// ErrInvalid is a configuration or request the store refuses to send.
	ErrInvalid = errors.New("objectstore: invalid configuration or request")
	// ErrUnreachable is a request that got no HTTP answer (network, TLS, timeout).
	ErrUnreachable = errors.New("objectstore: destination unreachable")
	// ErrTooLarge is an object larger than the store will write or read.
	ErrTooLarge = errors.New("objectstore: object too large")
	// ErrMismatch is a read back that differs from what was written.
	ErrMismatch = errors.New("objectstore: read back differs")
	// ErrListTruncated is a listing longer than the store reads.
	ErrListTruncated = errors.New("objectstore: too many objects to list")
	// errBlockedAddress is a connection to an address no destination may use.
	errBlockedAddress = errors.New("objectstore: address refused")
)

// awsIPv6Metadata is the EC2 instance metadata service over IPv6.
var awsIPv6Metadata = net.ParseIP("fd00:ec2::254")

// BlockedIP reports an address no destination may be reached at: unspecified,
// link-local (169.254.0.0/16, fe80::/10, which holds cloud metadata services),
// multicast, and the EC2 IPv6 metadata address. Loopback and private ranges
// stay allowed, as the recording archive has always allowed them.
func BlockedIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.Equal(awsIPv6Metadata)
}

// DialControl is the dial-time guard (BKP-UX-2 F8): whatever a host name
// resolved to, a connection to a blocked address is never opened. It is set on
// the backup client and on the recording store's client.
func DialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errBlockedAddress
	}
	ip := net.ParseIP(host)
	if ip == nil || BlockedIP(ip) {
		return errBlockedAddress
	}
	return nil
}

// StatusError is a provider answer outside 2xx. Only the status is kept.
type StatusError struct {
	Method string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("objectstore: %s answered HTTP %d", e.Method, e.Status)
}

var (
	segment         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	azureAccount    = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	azureContainer  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	errInvalidField = ErrInvalid
)

// ValidSegment reports whether s is one path segment of the key alphabet.
func ValidSegment(s string) bool { return s != "." && s != ".." && segment.MatchString(s) }

// ValidPrefix reports whether p is an empty or a relative, clean prefix of
// segments, at most 256 bytes.
func ValidPrefix(p string) bool {
	if len(p) > 256 || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return false
	}
	if p == "" {
		return true
	}
	for _, part := range strings.Split(p, "/") {
		if !ValidSegment(part) {
			return false
		}
	}
	return true
}

// Validate checks a destination. allowInsecureLoopback admits http:// to a
// loopback host only; the caller decides it from its own operator setting.
func Validate(c Config, allowInsecureLoopback bool) error {
	if !ValidPrefix(c.Prefix) {
		return errInvalidField
	}
	switch c.Kind {
	case "s3", "gcs", "azure":
	default:
		return errInvalidField
	}
	if !ValidSegment(c.Bucket) {
		return errInvalidField
	}
	if _, err := Endpoint(c.Endpoint, allowInsecureLoopback); err != nil {
		return err
	}
	if c.Kind == "s3" || c.Kind == "gcs" {
		if !(segment.MatchString(c.Region) || c.Kind == "gcs" && c.Region == "") || len(c.AccessKeyID) < 1 || len(c.AccessKeyID) > 256 || len(c.SecretAccessKey) < 1 || len(c.SecretAccessKey) > 4096 || strings.ContainsAny(c.AccessKeyID, "\r\n /,") || c.AccountName != "" || c.AccountKey != "" {
			return errInvalidField
		}
		return nil
	}
	k, err := base64.StdEncoding.DecodeString(c.AccountKey)
	clear(k)
	if err != nil || len(k) < 16 || len(k) > 128 || !azureAccount.MatchString(c.AccountName) || !azureContainer.MatchString(c.Bucket) || strings.Contains(c.Bucket, "--") || c.AccessKeyID != "" || c.SecretAccessKey != "" || c.Region != "" {
		return errInvalidField
	}
	return nil
}

// Endpoint is the SSRF guard for a custom endpoint: https only (http only to a
// loopback host when allowed), no user info, query, fragment or unusual path,
// and no unspecified, link-local (cloud metadata) or multicast address.
func Endpoint(raw string, allowInsecureLoopback bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || strings.ContainsAny(u.Path, "\\\x00") || path.Clean(u.Path) != "." && path.Clean(u.Path) != u.Path && strings.TrimSuffix(u.Path, "/") != path.Clean(u.Path) {
		return nil, ErrInvalid
	}
	// Generated object keys use only unreserved characters. Optional endpoint
	// base paths use the same alphabet, so Go's URL escaping matches the AWS
	// canonical URI and the Azure encoded resource exactly.
	for _, part := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if part != "" && !ValidSegment(part) {
			return nil, ErrInvalid
		}
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	local := strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && local && allowInsecureLoopback) {
		return nil, ErrInvalid
	}
	if ip != nil && BlockedIP(ip) {
		return nil, ErrInvalid
	}
	return u, nil
}

func hmacSHA256(key []byte, value string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(value))
	return h.Sum(nil)
}

// SignS3 signs with AWS SigV4, single-payload scheme with the payload digest
// (never UNSIGNED-PAYLOAD). Every x-amz-* header present and Content-MD5 are
// signed, because S3 refuses unsigned x-amz-* headers; a request without them
// signs exactly as the recording store always did.
// https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html
func SignS3(req *http.Request, c Config, payload []byte, now time.Time) {
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	stamp := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	req.Header.Set("x-amz-date", stamp)
	req.Header.Set("x-amz-content-sha256", digest)
	names := []string{"host"}
	for name := range req.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-amz-") || lower == "range" || lower == "content-md5" {
			names = append(names, lower)
		}
	}
	sort.Strings(names)
	var canonical strings.Builder
	for _, name := range names {
		value := req.Header.Get(name)
		if name == "host" {
			value = req.URL.Host
		}
		canonical.WriteString(name + ":" + strings.Join(strings.Fields(value), " ") + "\n")
	}
	signed := strings.Join(names, ";")
	request := req.Method + "\n" + req.URL.EscapedPath() + "\n" + canonicalQuery(req.URL) + "\n" + canonical.String() + "\n" + signed + "\n" + digest
	requestSum := sha256.Sum256([]byte(request))
	scope := date + "/" + c.Region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(requestSum[:])
	key := hmacSHA256([]byte("AWS4"+c.SecretAccessKey), date)
	key = hmacSHA256(key, c.Region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(key, toSign))
	clear(key)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKeyID+"/"+scope+",SignedHeaders="+signed+",Signature="+signature)
}

// canonicalQuery is the SigV4 canonical query string: names and values
// percent-encoded with RFC 3986 unreserved characters kept, sorted.
func canonicalQuery(u *url.URL) string {
	q := u.Query()
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		values := append([]string(nil), q[k]...)
		sort.Strings(values)
		for _, v := range values {
			parts = append(parts, awsEscape(k)+"="+awsEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// SignAzure signs with Azure Blob SharedKey, modern empty-zero Content-Length
// convention.
// https://learn.microsoft.com/en-us/rest/api/storageservices/authorize-with-shared-key
func SignAzure(req *http.Request, c Config, now time.Time) error {
	key, err := base64.StdEncoding.DecodeString(c.AccountKey)
	if err != nil {
		return ErrInvalid
	}
	defer clear(key)
	req.Header.Set("x-ms-date", now.Format(http.TimeFormat))
	req.Header.Set("x-ms-version", "2023-11-03")
	length := ""
	if req.ContentLength > 0 {
		length = strconv.FormatInt(req.ContentLength, 10)
	}
	values := []string{req.Method, req.Header.Get("Content-Encoding"), req.Header.Get("Content-Language"), length, req.Header.Get("Content-MD5"), req.Header.Get("Content-Type"), "", req.Header.Get("If-Modified-Since"), req.Header.Get("If-Match"), req.Header.Get("If-None-Match"), req.Header.Get("If-Unmodified-Since"), req.Header.Get("Range")}
	var names []string
	for k := range req.Header {
		if strings.HasPrefix(strings.ToLower(k), "x-ms-") {
			names = append(names, strings.ToLower(k))
		}
	}
	sort.Strings(names)
	var canonical strings.Builder
	for _, name := range names {
		canonical.WriteString(name + ":" + strings.Join(strings.Fields(req.Header.Get(name)), " ") + "\n")
	}
	resource := "/" + c.AccountName + req.URL.EscapedPath()
	query := req.URL.Query()
	names = nil
	for k := range query {
		names = append(names, strings.ToLower(k))
	}
	sort.Strings(names)
	for _, k := range names {
		v := query[k]
		sort.Strings(v)
		resource += "\n" + k + ":" + strings.Join(v, ",")
	}
	signature := base64.StdEncoding.EncodeToString(hmacSHA256(key, strings.Join(values, "\n")+"\n"+canonical.String()+resource))
	req.Header.Set("Authorization", "SharedKey "+c.AccountName+":"+signature)
	return nil
}

// DefaultClient is the transport for large objects: no proxy, TLS 1.2 or
// newer, bounded dial and header waits, no redirect ever followed, and no
// total timeout (each request carries its own deadline).
func DefaultClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: (&net.Dialer{Timeout: 10 * time.Second, Control: DialControl}).DialContext, MaxIdleConns: 4,
		MaxIdleConnsPerHost: 2, MaxConnsPerHost: 4, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 2 * time.Minute,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Store is one validated destination and its client.
type Store struct {
	c        Config
	endpoint *url.URL
	client   *http.Client
	partSize int
	maxParts int
	// Each request is bounded by its own deadline.
	partTimeout  time.Duration
	smallTimeout time.Duration
	// idleTimeout ends a read that has received nothing for this long.
	idleTimeout time.Duration
	now         func() time.Time
}

// Option adjusts a Store.
type Option func(*Store)

// WithClient replaces the HTTP client (tests, and the recording store's own).
func WithClient(c *http.Client) Option { return func(s *Store) { s.client = c } }

// WithPartSize sets the multipart part size in bytes.
func WithPartSize(n int) Option { return func(s *Store) { s.partSize = n } }

// WithIdleTimeout sets how long a read may receive nothing before it ends.
func WithIdleTimeout(d time.Duration) Option { return func(s *Store) { s.idleTimeout = d } }

// WithMaxParts sets the most parts one object may have.
func WithMaxParts(n int) Option { return func(s *Store) { s.maxParts = n } }

const (
	// DefaultPartSize is one part of a multipart or block upload: the only
	// buffer an upload holds.
	DefaultPartSize = 16 << 20
	// DefaultMaxParts is S3's part limit; 16 MiB × 10 000 is 156 GiB.
	DefaultMaxParts = 10000
)

// Open validates c and returns a Store for it.
func Open(c Config, allowInsecureLoopback bool, opts ...Option) (*Store, error) {
	if err := Validate(c, allowInsecureLoopback); err != nil {
		return nil, err
	}
	u, err := Endpoint(c.Endpoint, allowInsecureLoopback)
	if err != nil {
		return nil, err
	}
	return New(c, u, opts...), nil
}

// New returns a Store for an endpoint the caller has already validated.
func New(c Config, endpoint *url.URL, opts ...Option) *Store {
	if c.Kind == "gcs" && c.Region == "" {
		c.Region = "auto"
	}
	s := &Store{c: c, endpoint: endpoint, partSize: DefaultPartSize, maxParts: DefaultMaxParts,
		partTimeout: 10 * time.Minute, smallTimeout: 2 * time.Minute, idleTimeout: 2 * time.Minute, now: func() time.Time { return time.Now().UTC() }}
	for _, opt := range opts {
		opt(s)
	}
	if s.client == nil {
		s.client = DefaultClient()
	}
	return s
}

// Prefix is the destination's validated key prefix ("" for none).
func (s *Store) Prefix() string { return s.c.Prefix }

// Key joins the prefix and a name the caller has validated.
func (s *Store) Key(name string) string {
	if s.c.Prefix == "" {
		return name
	}
	return s.c.Prefix + "/" + name
}

func (s *Store) objectURL(key string, query url.Values) url.URL {
	u := *s.endpoint
	u.Path = strings.TrimSuffix(u.Path, "/") + "/" + s.c.Bucket
	if key != "" {
		u.Path += "/" + key
	}
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u
}

// do signs and sends one request with an in-memory body and returns the
// response. The caller closes the body. extra headers are set before signing.
func (s *Store) do(ctx context.Context, method, key string, query url.Values, body []byte, extra http.Header) (*http.Response, error) {
	u := s.objectURL(key, query)
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, ErrInvalid
	}
	if reader == nil {
		req.ContentLength = 0
	}
	for name, values := range extra {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	if s.c.Kind == "s3" || s.c.Kind == "gcs" {
		SignS3(req, s.c, body, s.now())
	} else if err = SignAzure(req, s.c, s.now()); err != nil {
		return nil, ErrInvalid
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, ErrUnreachable
	}
	return resp, nil
}

func statusError(method string, resp *http.Response) error {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return &StatusError{Method: method, Status: resp.StatusCode}
}

// Request is the recording store's whole-object operation, unchanged: PUT
// (1..limit bytes, as a block blob on Azure), GET (at most limit bytes) and
// DELETE (404 is success). It uses the Store's client, whose timeout the
// caller chose.
func (s *Store) Request(ctx context.Context, method, key string, data []byte, limit int) ([]byte, error) {
	if method == http.MethodPut && (len(data) == 0 || len(data) > limit) {
		return nil, ErrInvalid
	}
	extra := http.Header{}
	if method == http.MethodPut {
		extra.Set("Content-Type", "application/octet-stream")
		if s.c.Kind == "azure" {
			extra.Set("x-ms-blob-type", "BlockBlob")
		}
	}
	var body []byte
	if method == http.MethodPut {
		body = data
	}
	resp, err := s.doRecording(ctx, method, key, body, extra)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if method == http.MethodDelete && resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, statusError(method, resp)
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, ErrUnreachable
	}
	if len(out) > limit {
		return nil, ErrTooLarge
	}
	return out, nil
}

// doRecording sends the recording store's request exactly as it always did:
// the body reader is set for every method (an empty one for GET and DELETE).
func (s *Store) doRecording(ctx context.Context, method, key string, data []byte, extra http.Header) (*http.Response, error) {
	u := s.objectURL(key, nil)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(data))
	if err != nil {
		return nil, ErrUnreachable
	}
	for name, values := range extra {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	if s.c.Kind == "s3" || s.c.Kind == "gcs" {
		SignS3(req, s.c, data, s.now())
	} else if err = SignAzure(req, s.c, s.now()); err != nil {
		return nil, ErrUnreachable
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, ErrUnreachable
	}
	return resp, nil
}
