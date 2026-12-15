// Package dbcheck validates CP PostgreSQL connectivity without requiring a schema.
package dbcheck

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/lib/pq"
	"github.com/tunnexio/tunnex/apps/api/internal/dbconn"
)

// SafeError never includes driver messages: they can contain DSNs or server-controlled text.
func SafeError(err error) string {
	var dns *net.DNSError
	var cert *pgconn.PgError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var pqerr *pq.Error
	switch {
	case errors.As(err, &dns):
		return "database_dns_failed: check private DNS from the CP network"
	case errors.As(err, &unknown), errors.As(err, &hostname):
		return "database_tls_failed: check the CA, certificate hostname and TLS files"
	case errors.As(err, &cert):
		if strings.HasPrefix(cert.Code, "28") {
			return "database_auth_failed: check the database role and credential"
		}
		return "database_query_failed: check database permissions and server health"
	case errors.As(err, &pqerr):
		if strings.HasPrefix(string(pqerr.Code), "28") {
			return "database_auth_failed: check the database role and credential"
		}
		return "database_query_failed: check database permissions and server health"
	default:
		return "database_connection_failed: check private routing, firewall, TLS and credentials"
	}
}

// MinPoolConns and MaxPoolConns bound pool_max_conns (BYODB-UX-1 D11).
const (
	MinPoolConns = 8
	MaxPoolConns = 200
)

// ValidateURL constrains the common URL contract used by pgx and native libpq tools.
func ValidateURL(raw string, requireTLS bool) error {
	u, err := url.Parse(raw)
	if err != nil || u == nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Hostname() == "" || strings.Trim(u.Path, "/") == "" {
		return errors.New("database_url_invalid: provide a PostgreSQL URL with host and database")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || u.Fragment != "" {
		return errors.New("database_url_invalid: encode reserved characters and query parameters")
	}
	if requireTLS && query.Get("sslmode") != "verify-full" {
		return errors.New("database_tls_required: external PostgreSQL requires sslmode=verify-full")
	}
	for key, values := range query {
		if len(values) != 1 {
			return errors.New("database_url_invalid: duplicate connection parameters are not supported")
		}
		switch key {
		case "channel_binding":
			switch values[0] {
			case "require", "prefer", "disable":
			default:
				return errors.New("database_channel_binding_invalid: use require, prefer or disable")
			}
		case "pool_max_conns":
			// BYODB-UX-1 D11: small managed tiers need a smaller pool than the floor of 16. Below 8 the
			// scheduler's dedicated connection and background work starve interactive requests.
			n, err := strconv.Atoi(values[0])
			if err != nil || n < MinPoolConns || n > MaxPoolConns || strings.ContainsAny(values[0], "+-") {
				return fmt.Errorf("database_pool_size_invalid: pool_max_conns must be a whole number from %d to %d", MinPoolConns, MaxPoolConns)
			}
		case "sslmode", "sslrootcert", "sslcert", "sslkey", "connect_timeout", "application_name", "target_session_attrs":
		default:
			return errors.New("database_url_parameter_unsupported: use the documented common PostgreSQL URL parameters")
		}
	}
	return nil
}

// DumpEnvironment maps a URL to libpq variables. PGDATABASE itself does NOT
// expand a URI in pg_dump; passing the URI as argv would expose its password.
func DumpEnvironment(raw string, inherited []string) ([]string, error) {
	if err := ValidateURL(raw, false); err != nil {
		return nil, err
	}
	cfg, err := dbconn.ParseConfig(raw)
	if err != nil {
		return nil, errors.New("database_config_invalid")
	}
	u, _ := url.Parse(raw)
	query := u.Query()
	env := make([]string, 0, len(inherited)+12)
	for _, value := range inherited {
		if !strings.HasPrefix(value, "PG") {
			env = append(env, value)
		}
	}
	env = append(env, "PGHOST="+cfg.Host, "PGPORT="+strconv.Itoa(int(cfg.Port)), "PGDATABASE="+cfg.Database,
		"PGUSER="+cfg.User, "PGPASSWORD="+cfg.Password, "PGCONNECT_TIMEOUT=10", "PGCHANNELBINDING="+cfg.ChannelBinding)
	for key, variable := range map[string]string{"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY", "application_name": "PGAPPNAME", "target_session_attrs": "PGTARGETSESSIONATTRS"} {
		value := query.Get(key)
		if !query.Has(key) {
			value = os.Getenv(variable)
		}
		// pgx uses system roots by default; libpq otherwise looks for a private
		// ~/.postgresql/root.crt. Match the verified TLS runtime's trust policy.
		if key == "sslrootcert" && value == "" {
			mode := query.Get("sslmode")
			if !query.Has("sslmode") {
				mode = os.Getenv("PGSSLMODE")
			}
			if mode == "verify-full" {
				value = "system"
			}
		}
		if value != "" {
			env = append(env, variable+"="+value)
		}
	}
	return env, nil
}

// Run checks the actual drivers before migration. The timeout includes DNS and TLS.
// migration=true requires schema-create permission, but never creates a role or database.
func Run(parent context.Context, raw string, requireTLS, migration bool) error {
	if err := ValidateURL(raw, requireTLS); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	cfg, err := dbconn.ParseConfig(raw)
	if err != nil {
		return errors.New("database_config_invalid: check URL parameters and TLS files")
	}
	cfg.ConnectTimeout = 10 * time.Second
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return errors.New(SafeError(err))
	}
	defer conn.Close(ctx)
	var version int
	var writable, schemaCreate, citextInstalled, citextAvailable, dbCreate bool
	err = conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::int,
		NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off',
		has_schema_privilege(current_user, 'public', 'CREATE'),
		EXISTS (SELECT 1 FROM pg_extension WHERE extname='citext'),
		EXISTS (SELECT 1 FROM pg_available_extensions WHERE name='citext'),
		has_database_privilege(current_user, current_database(), 'CREATE')`).Scan(
		&version, &writable, &schemaCreate, &citextInstalled, &citextAvailable, &dbCreate)
	if err != nil {
		return errors.New(SafeError(err))
	}
	if !SupportedVersion(version) {
		return errors.New("database_version_unsupported: supported PostgreSQL majors are 16, 17 and 18")
	}
	if !writable {
		return errors.New("database_read_only: use the writable primary endpoint")
	}
	if migration && !schemaCreate {
		return errors.New("database_migration_permission_missing: migration role needs CREATE on public schema and ownership of Tunnex objects")
	}
	if migration {
		var foreignOwned bool
		err := conn.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname='public' AND c.relkind IN ('r','p','S','v','m','f')
			AND NOT pg_has_role(current_user,c.relowner,'USAGE')
			AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_class'::regclass
			  AND d.objid=c.oid AND d.deptype='e'))`).Scan(&foreignOwned)
		if err != nil {
			return errors.New(SafeError(err))
		}
		if foreignOwned {
			return errors.New("database_migration_ownership_missing: migration role must own the existing Tunnex objects")
		}
	}
	if !citextInstalled && (!migration || !citextAvailable || !dbCreate) {
		return errors.New("database_extension_missing: ask your DBA to install citext in the Tunnex database")
	}
	// Exercise the same pgx database/sql adapter used by migrations before DDL.
	if migration {
		db := stdlib.OpenDB(*cfg)
		defer db.Close()
		if err := db.PingContext(ctx); err != nil {
			return errors.New("database_migration_connection_failed: check migration credentials, TLS and URL parameters")
		}
	}
	return nil
}

// connectSignature is how pgx's ConnectError text begins; it goes on to name the user, the database and
// the host. Wrapped by pool acquisition, it can reach any log line that prints a query error.
const connectSignature = "failed to connect to `"

// IsConnectionError reports a database connection-class error: one whose text names the database's
// identity (BYODB-UX-1 D7).
func IsConnectionError(err error) bool {
	if err == nil {
		return false
	}
	var connect *pgconn.ConnectError
	if errors.As(err, &connect) || strings.Contains(err.Error(), connectSignature) {
		return true
	}
	// A connection that breaks after it was established fails with a bare network error that names the
	// database's address and port.
	var op *net.OpError
	if errors.As(err, &op) && op.Addr != nil {
		if _, port, splitErr := net.SplitHostPort(op.Addr.String()); splitErr == nil && port == databasePort() {
			return true
		}
	}
	return false
}

var registeredDatabasePort atomic.Value // string

// RegisterDatabaseURL tells LogError which port the control plane's database listens on, so network
// errors on that port are redacted. Without it (or with an empty URL), the PostgreSQL default 5432.
func RegisterDatabaseURL(raw string) {
	port := ""
	if u, err := url.Parse(raw); err == nil && u != nil {
		port = u.Port()
	}
	registeredDatabasePort.Store(port)
}

func databasePort() string {
	if port, _ := registeredDatabasePort.Load().(string); port != "" {
		return port
	}
	return "5432"
}

// LogError is the loggable form of any error: a database connection error is redacted with SafeError,
// every other error is unchanged.
func LogError(err error) string {
	if err == nil {
		return ""
	}
	if IsConnectionError(err) {
		return SafeError(err)
	}
	return err.Error()
}

// RedactLogText redacts a log value that carries a database connection error's text, for loggers that
// only see strings.
func RedactLogText(value string) (string, bool) {
	if strings.Contains(value, connectSignature) {
		return SafeError(errors.New("redacted")), true
	}
	return value, false
}
