// Command server is the Tunnex control-plane API.
//
// Boot sequence:
//
//	S0.1 — structured logging, /healthz, graceful shutdown.
//	S0.3 — first-boot secrets bootstrap (fail-loud), crypto self-test, mailer.
//
// Database, Redis, auth, and the node-agent control protocol layer on later.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/tunnexio/tunnex/apps/api/internal/backupcloud"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tunnexio/tunnex/apps/api/internal/dbconn"

	"github.com/google/uuid"
	"golang.org/x/net/netutil"

	"github.com/tunnexio/tunnex/apps/api/db"
	"github.com/tunnexio/tunnex/apps/api/db/sqlc"
	"github.com/tunnexio/tunnex/apps/api/internal/accesslog"
	"github.com/tunnexio/tunnex/apps/api/internal/agentca"
	"github.com/tunnexio/tunnex/apps/api/internal/agentruntime"
	"github.com/tunnexio/tunnex/apps/api/internal/aiegress"
	"github.com/tunnexio/tunnex/apps/api/internal/aigateway"
	"github.com/tunnexio/tunnex/apps/api/internal/aitransport"
	"github.com/tunnexio/tunnex/apps/api/internal/alerts"
	"github.com/tunnexio/tunnex/apps/api/internal/appaccess"
	"github.com/tunnexio/tunnex/apps/api/internal/appdomains"
	"github.com/tunnexio/tunnex/apps/api/internal/auditretention"
	"github.com/tunnexio/tunnex/apps/api/internal/auth"
	"github.com/tunnexio/tunnex/apps/api/internal/backupschedule"
	"github.com/tunnexio/tunnex/apps/api/internal/beam"
	"github.com/tunnexio/tunnex/apps/api/internal/bootstrap"
	"github.com/tunnexio/tunnex/apps/api/internal/cliauth"
	"github.com/tunnexio/tunnex/apps/api/internal/config"
	"github.com/tunnexio/tunnex/apps/api/internal/connectivity"
	"github.com/tunnexio/tunnex/apps/api/internal/crypto"
	"github.com/tunnexio/tunnex/apps/api/internal/dbcheck"
	"github.com/tunnexio/tunnex/apps/api/internal/dbstatus"
	"github.com/tunnexio/tunnex/apps/api/internal/devices"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdnresolver"
	"github.com/tunnexio/tunnex/apps/api/internal/fqdnresources"
	"github.com/tunnexio/tunnex/apps/api/internal/hostupgrade"
	apphttp "github.com/tunnexio/tunnex/apps/api/internal/http"
	"github.com/tunnexio/tunnex/apps/api/internal/invites"
	"github.com/tunnexio/tunnex/apps/api/internal/ipsec"
	"github.com/tunnexio/tunnex/apps/api/internal/k8s"
	"github.com/tunnexio/tunnex/apps/api/internal/leader"
	"github.com/tunnexio/tunnex/apps/api/internal/licence"
	applog "github.com/tunnexio/tunnex/apps/api/internal/log"
	"github.com/tunnexio/tunnex/apps/api/internal/machineauth"
	"github.com/tunnexio/tunnex/apps/api/internal/mail"
	"github.com/tunnexio/tunnex/apps/api/internal/mailsettings"
	"github.com/tunnexio/tunnex/apps/api/internal/mcpdecision"
	"github.com/tunnexio/tunnex/apps/api/internal/mcpoauth"
	"github.com/tunnexio/tunnex/apps/api/internal/mcptoolapproval"
	"github.com/tunnexio/tunnex/apps/api/internal/mcptoolpolicy"
	"github.com/tunnexio/tunnex/apps/api/internal/metrics"
	"github.com/tunnexio/tunnex/apps/api/internal/mfa"
	"github.com/tunnexio/tunnex/apps/api/internal/nodepush"
	"github.com/tunnexio/tunnex/apps/api/internal/nodes"
	"github.com/tunnexio/tunnex/apps/api/internal/ovpn"
	"github.com/tunnexio/tunnex/apps/api/internal/ovpnca"
	"github.com/tunnexio/tunnex/apps/api/internal/passwordpolicy"
	"github.com/tunnexio/tunnex/apps/api/internal/policy"
	"github.com/tunnexio/tunnex/apps/api/internal/policyspec"
	"github.com/tunnexio/tunnex/apps/api/internal/release"
	"github.com/tunnexio/tunnex/apps/api/internal/sandboxes"
	"github.com/tunnexio/tunnex/apps/api/internal/sandboxproduct"
	"github.com/tunnexio/tunnex/apps/api/internal/sandboxrunner"
	"github.com/tunnexio/tunnex/apps/api/internal/secrets"
	"github.com/tunnexio/tunnex/apps/api/internal/serveraccess"
	"github.com/tunnexio/tunnex/apps/api/internal/session"
	"github.com/tunnexio/tunnex/apps/api/internal/sites"
	"github.com/tunnexio/tunnex/apps/api/internal/tenancy"
	"github.com/tunnexio/tunnex/apps/api/internal/vault"
	"github.com/tunnexio/tunnex/apps/api/internal/workflowprovenance"
	"github.com/tunnexio/tunnex/packages/apptransport/restorebarrier"
)

func main() {
	cfg := config.Load()
	dbcheck.RegisterDatabaseURL(cfg.DatabaseURL)

	logger := applog.New(cfg.LogLevel)
	slog.SetDefault(logger)
	beamDevelopmentCA, beamDevelopmentLoopback, err := cfg.BeamDevelopmentTrust()
	if err != nil {
		logger.Error("beam_development_trust_invalid")
		os.Exit(1)
	}
	if cfg.ValidateAPITLS() != nil || validateSandboxProductConfiguration(cfg) != nil {
		logger.Error("api_tls_configuration_invalid")
		os.Exit(1)
	}
	if err := cfg.ValidateAppAccessRestoreMarker(); err != nil {
		logger.Error("app_access_restore_marker_required")
		os.Exit(1)
	}
	if err := restorebarrier.Check(cfg.AppAccessRestoreMarker); err != nil {
		logger.Error("app_access_restore_pending")
		os.Exit(1)
	}

	// --- S0.3: bootstrap roots of trust (fail loudly, never regenerate) ---
	// S10.1: an operator-provided master/session source pre-empts the volume (an
	// ephemeral K8s pod has no writable secrets volume). File-mount is preferred;
	// env is a weaker fallback — warn on it so the posture is visible in the log.
	ext := secrets.ExternalSecrets{
		Master:  secrets.ExternalSource{File: cfg.MasterKeyFile, Value: cfg.MasterKey},
		Session: secrets.ExternalSource{File: cfg.SessionSecretFile, Value: cfg.SessionSecret},
	}
	if cfg.MasterKey != "" && cfg.MasterKeyFile == "" {
		logger.Warn("master_key_from_env",
			slog.String("advice", "prefer TUNNEX_MASTER_KEY_FILE (a mounted secret) — env leaks via process listing, crash dumps, and kubectl describe"),
		)
	}
	sec, err := secrets.LoadOrInitExt(cfg.SecretsDir, ext)
	if err != nil {
		logger.Error("secrets_bootstrap_failed",
			slog.String("secrets_dir", cfg.SecretsDir),
			slog.String("error", dbcheck.LogError(err)),
		)
		os.Exit(1)
	}

	sealer, err := crypto.NewSealer(sec.MasterKey)
	if err != nil {
		logger.Error("sealer_init_failed", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	if err := crypto.SelfTest(sealer); err != nil {
		logger.Error("crypto_selftest_failed", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}

	mailCfg := mail.Config{
		Host:     cfg.SMTP.Host,
		Port:     cfg.SMTP.Port,
		From:     cfg.SMTP.From,
		Username: cfg.SMTP.Username,
		Password: cfg.SMTP.Password,
		// ⛔ ITS OWN VARIABLE (S12.13 D1). This read `!cfg.IsProduction()` — so TUNNEX_ENV, which says what
		// KIND of deployment this is, silently decided how mail behaved. Setting five SMTP variables
		// correctly still produced a mailer labelled `smtp+log` and a log line that said mail was not sent.
		// It was sending. One flag must not govern two unrelated things.
		DevLogging: cfg.SMTP.DevLog,
	}
	var mailer mail.Mailer = mail.New(mailCfg, logger)

	// Log fingerprints (never the secrets). Stable fingerprints across restarts
	// prove keys were reused, not regenerated.
	logger.Info("secrets_ready",
		slog.Bool("first_boot", sec.GeneratedAny),
		slog.String("master_key_fp", secrets.Fingerprint(sec.MasterKey)),
		slog.String("session_secret_fp", secrets.Fingerprint(sec.SessionSecret)),
		slog.String("mailer", mailer.Kind()),
	)

	// ⛔ THE BOOT LINE NAMES THE DESTINATION, NOT THE MECHANISM (S12.13 D2). `mailer=smtp+log` was accurate
	// and unreadable: the `+` says "SMTP and also a log copy" to one reader and "logs instead of SMTP" to
	// another, and the second reader has no way to discover they were wrong except by not receiving an
	// email. This says where mail goes, in words, so the question is answered at install rather than at the
	// first missing invitation.
	// The effective destination is logged after loading the saved server override.

	// sealer and mailer are consumed by auth/SSO flows starting in EPIC 2.
	_ = sealer
	_ = mailer

	// --- S0.4: self-provision the schema so `docker compose up` just works ---
	if cfg.ExternalDatabase {
		if err := dbcheck.Run(context.Background(), cfg.DatabaseURL, os.Getenv("TUNNEX_DATABASE_REQUIRE_TLS") != "false", cfg.AutoMigrate); err != nil {
			logger.Error("database_preflight_failed", slog.String("error", dbcheck.LogError(err)))
			os.Exit(1)
		}
	}
	if cfg.AutoMigrate {
		if cfg.DatabaseURL == "" {
			logger.Error("auto_migrate_failed", slog.String("error", "DATABASE_URL is empty"))
			os.Exit(1)
		}
		if err := db.Up(cfg.DatabaseURL); err != nil {
			logger.Error("auto_migrate_failed", slog.String("error", dbcheck.SafeError(err)))
			os.Exit(1)
		}
		if v, dirty, ok, _ := db.Version(cfg.DatabaseURL); ok {
			logger.Info("schema_migrated", slog.Uint64("version", uint64(v)), slog.Bool("dirty", dirty))
		}
	}

	// Database connection pool (used by the tenancy services).
	pool, err := dbconn.NewPool(context.Background(), cfg.DatabaseURL)
	if err != nil {
		logger.Error("db_pool_failed", slog.String("error", dbcheck.SafeError(err)))
		os.Exit(1)
	}
	defer pool.Close()
	emailSettings := mailsettings.New(pool, sealer, mailCfg, logger)
	mailer = emailSettings
	emailView, mailErr := emailSettings.Get(context.Background())
	mailReady := emailView.Enabled
	if mailErr != nil {
		// Email delivery refuses until the saved configuration can be read again;
		// unrelated server functions remain available for diagnosis and recovery.
		logger.Error("email_configuration_unavailable", slog.String("delivery", "blocked; no fallback provider used"))
	} else {
		logger.Info("mail_destination", slog.Bool("smtp_configured", mailReady), slog.String("configuration_source", emailView.Source))
		if !mailReady {
			fmt.Fprintln(os.Stdout, "Email delivery is disabled. Configure it in Settings > Email delivery after sign-in. Invitations can be shared manually until then.")
		}
	}
	logger.Info("db_pool_configured", slog.Int("max_connections", int(pool.Config().MaxConns)))

	// S10.1/S6.6 validate-never-generate: pgxpool.New is LAZY, so an unreachable
	// EXTERNAL store would otherwise fail only on first query. Ping at boot so a bad
	// TUNNEX_DATABASE_URL fails LOUD here, not later under a user request.
	{
		pingCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := pool.Ping(pingCtx); err != nil {
			cancel()
			// BYODB-UX-1 D7: a driver error names the host, user and database; log only the redacted code.
			logger.Error("db_unreachable",
				slog.Bool("external", cfg.ExternalDatabase),
				slog.String("error", dbcheck.SafeError(err)),
			)
			os.Exit(1)
		}
		cancel()
	}

	// Session store (Redis) + session-backed authentication.
	sessions, err := session.New(cfg.RedisURL, cfg.SessionIdleTTL, cfg.SessionAbsoluteTTL)
	if err != nil {
		logger.Error("session_store_failed", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	// redis.NewClient is also lazy — ping so an unreachable external Redis fails loud at boot.
	{
		pingCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := sessions.Client().Ping(pingCtx).Err(); err != nil {
			cancel()
			logger.Error("redis_unreachable",
				slog.Bool("external", cfg.ExternalRedis),
				slog.String("error", dbcheck.LogError(err)),
			)
			os.Exit(1)
		}
		cancel()
	}
	logger.Info("store_ready",
		slog.Bool("db_external", cfg.ExternalDatabase),
		slog.Bool("redis_external", cfg.ExternalRedis),
	)
	if !cfg.CookieSecure {
		logger.Warn("cookie_insecure",
			slog.String("warning", "session cookie Secure flag is OFF — development only; set TUNNEX_COOKIE_SECURE=true in production"))
	}
	// APP_BASE_URL builds every email link (verify, reset, invite). Left at the
	// localhost default on a remote deploy, those links point at localhost and are
	// UNREACHABLE from a user's machine — a silent, confusing failure (POC-surfaced).
	// Warn loudly so it's caught at boot, not by a user who can't verify their email.
	if cfg.AppBaseURLLooksLocal() {
		logger.Warn("app_base_url_local",
			slog.String("app_base_url", cfg.AppBaseURL),
			slog.String("warning", "APP_BASE_URL points at localhost — email verification/reset/invite links will be UNREACHABLE from other machines. Set APP_BASE_URL to this server's public URL for any non-local deployment."))
	}

	// Agent CA (root of trust for tunnex-node mTLS): load-or-create, sealed under
	// the master key, fail-loud on unusable, self-test at boot.
	agentCA, caFirstBoot, err := agentca.LoadOrCreate(context.Background(), sqlc.New(pool), sealer)
	if err != nil {
		logger.Error("agent_ca_failed", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	if err := agentCA.SelfTest(); err != nil {
		logger.Error("agent_ca_selftest_failed", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	logger.Info("agent_ca_ready", slog.Bool("first_boot", caFirstBoot), slog.String("ca_fp", agentCA.Fingerprint()))

	authSvc := auth.NewService(pool, mailer, cfg.AppBaseURL, sessions, logger)
	// ⛔ ONE MANAGER, SHARED. Every gated question — gateway enrolment, org creation, SSO, IdP sync — must
	// read the SAME entitlement. Two managers would be two answers, and the one a capability happened to
	// hold would decide what a customer could do.
	//
	// ⚠ Its zero value is Community, which is the fail-open default: a deployment with no key is complete
	// and supported, not broken.
	// ⛔ READ-THROUGH, NOT LOAD-AT-BOOT. The manager was memory-only and an installed licence evaporated on
	// restart. Persisting alone would only have converted that into "the licence exists on some replicas and
	// not others" — N pods all SERVE (main.go's leadership note), and there is no cross-replica channel, so
	// a boot-cached verdict means a gateway enrolment refused by one pod succeeds on the next.
	//
	// ⚠ The TTL is the bounded window in which two replicas may disagree, and it is floored inside WithStore
	// because a zero — which is what an unset field is — would make this a database query per request.
	// ⛔ THE ONLY WAY INTO A FRESH DEPLOYMENT. There is no public signup, so without this a new install has
	// no account and no way to make one. Idempotent: on any deployment that has ever had a user it does
	// nothing and prints nothing — a restart must not be a security event.
	if cfg.BootstrapOrgName == "" && cfg.BootstrapGatewayTokenHash == "" {
		// Existing non-installer deployments retain their established bootstrap.
		if e := bootstrap.EnsureAdmin(context.Background(), sqlc.New(pool), logger, os.Stdout, cfg.AdminEmail, mailer); e != nil {
			logger.Error("bootstrap_admin_failed", slog.String("err", dbcheck.LogError(e)))
		}
	} else {
		if e := bootstrap.EnsureInstallation(context.Background(), pool, logger, os.Stdout, cfg.AdminEmail, mailer, bootstrap.Installation{
			OrganizationName: cfg.BootstrapOrgName,
			GatewayTokenHash: cfg.BootstrapGatewayTokenHash,
			GatewayName:      cfg.BootstrapGatewayName,
		}); e != nil {
			logger.Error("bootstrap_admin_failed", slog.String("err", dbcheck.LogError(e)))
			os.Exit(1)
		}
	}
	licenceMgr := (&licence.Manager{}).WithStore(
		apphttp.NewLicenceStore(pool), licence.DefaultRefreshInterval, logger)

	nodeSvc := nodes.NewService(pool, agentCA, sealer).WithLicence(licenceMgr)
	// S7.2: wire the Zero Trust policy source for the desired state (nil in the open
	// build -> no policy field -> agents keep the legacy mesh).
	nodeSvc.SetPolicyProvider(apphttp.NewNodePolicyProvider(pool, licenceMgr))
	if !sandboxproduct.Shelved && cfg.SandboxFixtureOrgID != "" {
		nodeSvc.UseSandboxQualificationTransport()
	}
	nodes.LogPolicyHealthTuning(logger) // S7.4b: assumed R + derived T (operator discoverability)
	pushHub := nodepush.New()
	// One post-commit invalidator serves both resolver lifecycle transitions and
	// explicit organization FQDN opt-in changes. Reusing it keeps every policy
	// withdrawal on the same active-node wake path.
	fqdnInvalidator := policy.NewFQDNInvalidator(pool, pushHub)
	deviceSvc := devices.NewService(pool, pushHub, logger).WithLicence(licenceMgr)
	// WF-OVPN-6: device-approval ENFORCEMENT follows the edition (enterprise only). The open build never
	// enforces approval, so a stored device_approval='on' can't trap new devices when the admin surface is
	// edition-gated away.
	deviceSvc.SetApprovalEnforced(apphttp.NewDeviceApprovalEdition())
	deviceSvc.SetDialResolver(nodeSvc.NodeDial) // WF-A D-WFA-6: a new device's config dials the active hub
	// S12.12 D7: the SAME derivation the dial resolver uses, asked as a set — which gateways a MANAGED device
	// can be transferred onto without re-issuing its config. Wired here rather than inferred at the call site
	// so the transfer's report and the device list's staleness answer the question from one place.
	deviceSvc.SetSelfHomingNodes(nodeSvc.SelfHomingNodes)
	siteSvc := sites.NewService(pool)
	k8sSvc := k8s.NewService(pool)
	k8sSvc.SetNotifier(pushHub) // M5: a K8s sweep (grant-cascading) rides the <5s push path, not the ~25s long-poll
	// S9.1 Part-2: the static-export enrichment source — the org's approved routed ranges (the SAME one
	// truth the Tunnex client polls, sites.ListRoutedRanges) + whether it has cross-site DNS forwarding.
	deviceSvc.SetExportEnrich(func(ctx context.Context, orgID uuid.UUID) ([]string, bool, error) {
		ranges, err := siteSvc.ListRoutedRanges(ctx, orgID)
		if err != nil {
			return nil, false, err
		}
		// hasDNS = "is there a REACHABLE resolver to bake into a static profile?" — derived from the SAME
		// routed-forwards the dynamic client gets (one truth), so it covers BOTH site DNS forwards AND the
		// S10.3 K8s cluster-zone → DNS-VIP resolvers. `ranges` now includes the K8s VIP ranges, so the K8s
		// resolver passes the reachability gate. (This also makes needs_reexport fire on a VIP-range change:
		// staticRanges is baked from `ranges`, which now carries the VIP ranges.)
		fwds, ferr := siteSvc.ListRoutedForwards(ctx, orgID, ranges)
		if ferr != nil {
			return nil, false, ferr
		}
		return ranges, len(fwds) > 0, nil
	})
	// OpenVPN control-plane service (S9.1, D-S9.1-6 open-edition). The client CA loads LAZILY
	// (D-S9.5-OPTIN(a)): generated on the first export in an opted-in org, NEVER at boot — so a
	// deployment that never uses OpenVPN has no OVPN CA row (the zero-config golden at the platform tier).
	ovpnSvc := ovpn.NewService(sqlc.New(pool), func(ctx context.Context) (*ovpnca.CA, error) {
		ca, _, err := ovpnca.LoadOrCreate(ctx, sqlc.New(pool), sealer)
		return ca, err
	}, sealer)
	// D-S9.6: deliver the gateway's OVPN server material as desired state (mint-once via EnsureServerCert).
	nodeSvc.SetOVPNServerCertProvider(func(ctx context.Context, orgID, nodeID uuid.UUID) (string, string, string, error) {
		return ovpnSvc.EnsureServerCert(ctx, orgID, nodeID, "gateway-"+nodeID.String())
	})
	// S9.1 Slice 5: the SHARED CRL rebuild seam wired to BOTH revocation paths (device revoke + node revoke),
	// plus CRL delivery (crl-verify always-on, lazy-inits an empty CRL).
	deviceSvc.SetRebuildCRL(ovpnSvc.RebuildCRL)
	nodeSvc.SetRebuildCRL(ovpnSvc.RebuildCRL)
	// S13.1: the full-sweep reconciliation signal a re-key fires AFTER its transaction commits. A re-key changes
	// the gateway's WireGuard public key, so every peer's AllowedIPs and every site link must reconcile — the same
	// org-wide fan-out devices.PushOrgNodes uses, reached through the same hub.
	nodeSvc.SetPushOrg(deviceSvc.PushOrgNodes)
	// S13.1 D5 (Wall 6): a recovered gateway brings its users back with it. Only cascade-revoked devices —
	// a deliberately revoked laptop is never revived by a gateway rebuild.
	nodeSvc.SetRestoreDevices(func(ctx context.Context, orgID, nodeID uuid.UUID) (int, int, error) {
		// Same node in both positions, and no actor: a re-keyed gateway keeps its devices where they were, and
		// no human was present — the gateway proved possession of its own key.
		res, err := deviceSvc.RestoreCascadeRevokedDevices(ctx, orgID, nodeID, nodeID, nil)
		if err != nil {
			return 0, 0, err
		}
		readdressed := 0
		for _, r := range res {
			if !r.KeptAddress {
				readdressed++
			}
		}
		return len(res), readdressed, nil
	})
	nodeSvc.SetOVPNCRLProvider(ovpnSvc.GetCRL)
	cliAuthSvc := cliauth.NewService(pool, sealer)
	machineAuthSvc := machineauth.NewService(pool, sealer) // S10.2: machine credentials (GitOps operator)
	mfaSvc := mfa.NewService(pool, sealer, mailer, logger)

	// S7.5.1 access-log health is SHARED between the flow-event ingester and
	// query adapter. Durable tenant retention state supersedes its legacy
	// process-local sweep fields on the HTTP surface.
	flowHealth := accesslog.NewHealth()
	retentionSvc := accesslog.NewRetentionService(pool)
	auditRetentionSvc := auditretention.NewService(pool)

	// ⛔ THE CRL REBUILD IS WIRED HERE OR DEACTIVATION'S CERT REVOCATION NEVER REACHES A GATEWAY. The certs
	// are marked revoked in the transaction either way; without this the org's published CRL stays stale
	// until some other path rebuilds it, and the refusal falls back to ccd-exclusive alone.
	membersSvc := tenancy.NewMembershipService(pool, sessions).
		WithDevicePusher(deviceSvc).
		WithCRLRebuilder(ovpnCRLRebuilder{ovpnSvc})
	idpSyncPort := apphttp.NewIdpSyncPort(pool, sealer, membersSvc, deviceSvc, licenceMgr, logger)
	var releaseStatus *release.Status
	var releaseBootstrap *release.BootstrapRelease
	currentRelease := release.Current{Sequence: cfg.ReleaseSequence, Version: cfg.ReleaseVersion, SourceSHA: cfg.ReleaseSourceSHA, Protocol: policyspec.ProtocolVersion}
	if cfg.ReleaseManifestPath != "" {
		signed, loadErr := release.Load(cfg.ReleaseManifestPath, cfg.ReleasePublicKey)
		if loadErr != nil {
			logger.Warn("release_manifest_unavailable", slog.String("error", dbcheck.LogError(loadErr)))
			// Keep the failure visible to authenticated operators. A configured but
			// unverifiable release descriptor is evidence that the installation's
			// trusted update metadata is missing or tampered; hiding the upgrade
			// surface makes recovery needlessly opaque. Never mark it available.
			releaseStatus = &release.Status{
				Verified:       false,
				State:          "failed",
				Reason:         "installation verification failed; updates are blocked",
				PreflightState: "unknown",
				BackupState:    "unknown",
				RollbackState:  "available",
				ApprovalMode:   "host_command_only",
			}
		} else {
			if metadata, metadataErr := release.BootstrapReleaseFromSigned(signed, cfg.ReleaseManifestURL, cfg.ReleasePublicKey); metadataErr == nil {
				releaseBootstrap = &metadata
			} else {
				logger.Warn("bootstrap_release_metadata_unavailable", slog.String("error", dbcheck.LogError(metadataErr)))
			}
			// The installed descriptor is itself the authoritative provenance for a
			// fresh install. Do not rely on optional dotenv copies of those fields.
			currentRelease.Sequence = signed.Manifest.Sequence
			currentRelease.Version = signed.Manifest.Version
			currentRelease.SourceSHA = signed.Manifest.SourceSHA
			status := release.Compare(currentRelease, signed.Manifest)
			releaseStatus = &status
		}
	}
	var releaseStatusProvider func() *release.Status
	var releaseRefresh func(context.Context) error
	var stopReleasePoll func()
	if cfg.ReleaseUpdateCheck && cfg.ReleaseCatalogURL != "" && (releaseStatus == nil || releaseStatus.Verified) {
		checker := release.NewChecker(currentRelease, cfg.ReleasePublicKey, cfg.ReleaseCatalogURL, releaseStatus)
		releaseStatusProvider = checker.Status
		releaseRefresh = checker.Refresh
		releasePollCtx, cancelReleasePoll := context.WithCancel(context.Background())
		stopReleasePoll = cancelReleasePoll
		go func() {
			refresh := func() {
				if err := checker.Refresh(releasePollCtx); err != nil {
					logger.Debug("release_catalog_refresh_failed", slog.String("error", dbcheck.LogError(err)))
				}
			}
			refresh()
			ticker := time.NewTicker(6 * time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-releasePollCtx.Done():
					return
				case <-ticker.C:
					refresh()
				}
			}
		}()
	}

	systemQueries := sqlc.New(pool)
	hostUpgradeSvc := hostupgrade.New(cfg.HostUpgradeRequestPath, cfg.HostUpgradeStatusPath, hostupgrade.SQLAudit(systemQueries)).
		WithBackupAudit(hostupgrade.SQLBackupAudit(systemQueries))
	if hostUpgradeSvc.Available() {
		if releaseStatus != nil {
			releaseStatus.ApprovalMode = "host_updater"
		}
		if releaseStatusProvider != nil {
			provider := releaseStatusProvider
			releaseStatusProvider = func() *release.Status {
				status := provider()
				if status == nil {
					return nil
				}
				copy := *status
				copy.ApprovalMode = "host_updater"
				return &copy
			}
		}
	}
	alertPublisher := alerts.NewOutboxPublisher(alerts.NewPostgresOutbox(pool))
	// BYODB-UX-1 D4, D5, D6. The elector exists before the router so the Database card can report its
	// state; it starts campaigning further down. Its pooling verdict and the outage monitor publish
	// deployment database alerts to the organization that receives backup alerts, from whichever replica
	// has the evidence: under transaction pooling no replica leads, so the leader-gated tick never would.
	elector := &leader.Elector{}
	databaseAlerts := alerts.NewDatabaseAlerts(alerts.NewPostgresBackupAlertStore(pool), alertPublisher)
	elector.OnPooling = databaseAlerts.TransactionPooling
	databaseStatus := &dbstatus.Source{Pool: pool, URL: cfg.DatabaseURL, External: cfg.ExternalDatabase,
		Scheduler: func() string { return string(elector.State()) }}
	databaseMonitor := dbstatus.NewMonitor(pool.Ping, databaseAlerts.Outage).WithSaturation(func() bool {
		stat := pool.Stat()
		return stat.AcquiredConns() >= stat.MaxConns()
	})
	// Configuration makes AI available; independent org opt-in and applied
	// policies grant access. Community requires no paid runtime entitlement.
	var aiPolicies *aigateway.Policies
	var aiWorkloads *aigateway.Workloads
	var aiStaticKeys *aigateway.StaticKeys
	var aiInternal *aigateway.InternalEndpoints
	var aiAdapter *aigateway.Adapter
	var aiRequestLog *aigateway.RequestLog
	aiRuntime := agentruntime.New(pool, nil)
	aiCredentials := aigateway.NewCredentials(pool, aiRuntime, nil)
	if cfg.AIGatewayURL != "" {
		engine, engineErr := aigateway.NewEngine(cfg.AIGatewayURL, cfg.AIGatewayAdminUser, cfg.AIGatewayAdminPassword)
		if engineErr != nil {
			logger.Error("ai_gateway_invalid_configuration")
			os.Exit(1)
		}
		aiPolicies = aigateway.NewPolicies(pool, sealer, engine)
		aiPolicies.SetAlertPublisher(alertPublisher)
		if err := aiPolicies.ConfigureVPNIngress(cfg.AIVPNHostname, cfg.AIVPNNodeID, cfg.AIVPNAddress); err != nil {
			logger.Error("invalid VPN AI ingress configuration")
			os.Exit(1)
		}
		aiPolicies.ConfigureAutomaticVPNIngress(cfg.AIVPNAuto)
		aiPolicies.EnableProviderManagement(cfg.AIProviderManagementEnabled)
		if cfg.AICustomEndpointsFile != "" || cfg.AICustomProxyURL != "" {
			customPolicy, customErr := aiegress.LoadPolicy(cfg.AICustomEndpointsFile)
			if customErr != nil || !cfg.AIProviderManagementEnabled || engine.ConfigureCustomProxy(cfg.AICustomProxyURL) != nil {
				logger.Error("ai_custom_invalid_configuration")
				os.Exit(1)
			}
			aiPolicies.ConfigureCustomProviders(customPolicy)
			sageMakerEndpoints := []string{}
			for _, endpoint := range customPolicy.Endpoints {
				if endpoint.Provider == "sagemaker" {
					sageMakerEndpoints = append(sageMakerEndpoints, endpoint.URL)
				}
			}
			if engine.ConfigureSageMakerEndpoints(sageMakerEndpoints) != nil {
				logger.Error("ai_sagemaker_invalid_configuration")
				os.Exit(1)
			}
		}
		if cfg.AIProviderManagementEnabled {
			if aiPolicies.ConfigureNativeProviderOperations() != nil {
				logger.Error("ai_provider_operations_invalid_configuration")
				os.Exit(1)
			}
		}
		aiCredentials = aigateway.NewCredentials(pool, aiRuntime, aiPolicies)
		aiWorkloads, engineErr = aigateway.NewWorkloads(aiPolicies, cfg.AppBaseURL, aigateway.WorkloadOptions{TransportPolicyManaged: true})
		if engineErr != nil {
			logger.Error("ai_workload_invalid_configuration")
			os.Exit(1)
		}
		// AI-KEYS-1: static keys share the Redis rate limiter used for MCP calls,
		// so a per-minute limit holds across control-plane replicas.
		aiStaticKeys = aigateway.NewStaticKeys(aiWorkloads, mcpdecision.NewRedisLimiter(sessions.Client()))
		aiInternal = aigateway.NewInternalEndpoints(aiWorkloads, aiStaticKeys)
		// AI-READY-1: TraceAuthorize lets the request log attribute the call.
		aiAdapter, engineErr = aigateway.NewAdapter(cfg.AIGatewayURL, aigateway.TraceAuthorize(aigateway.DefaultAuthorize(aiWorkloads, aiCredentials)))
		if engineErr != nil {
			logger.Error("ai_gateway_invalid_configuration")
			os.Exit(1)
		}
		// AI-COMPAT-1: administrator limits (TUNNEX_AI_*) and concurrency
		// leases shared by every API replica through Redis.
		aiLimits, limitsErr := aigateway.LoadAdapterLimits(os.Getenv)
		if limitsErr == nil {
			limitsErr = aiAdapter.ConfigureLimits(aiLimits)
		}
		if limitsErr != nil {
			logger.Error("ai_gateway_limits_invalid", slog.String("error", dbcheck.LogError(limitsErr)))
			os.Exit(1)
		}
		aiAdapter.ConfigureSharedLeases(aigateway.NewRedisLeases(sessions.Client()))
		aiAdapter.ConfigureVideoStore(pool)
		aiRequestLog = aigateway.NewRequestLog(pool, aiPolicies, logger)
		aiAdapter.ConfigureRequestLog(aiRequestLog)
		aiCredentials.SetAvailable(true)
	}
	relayLimits, err := connectivity.LoadIssuanceLimits(os.Getenv)
	if err != nil {
		logger.Error("relay_issuance_configuration_invalid", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	module, err := initializeSandboxProduct(cfg, func() error {
		checkCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return sandboxes.CheckModuleRetired(checkCtx, pool)
	}, func() (sandboxModule, error) {
		sandboxStore := sandboxes.NewStore(pool).WithPolicyNotify(fqdnInvalidator.InvalidateOrg)
		fixtureAvailable := cfg.SandboxFixtureOrgID != ""
		if fixtureAvailable {
			sandboxStore.WithQualificationOrg(uuid.MustParse(cfg.SandboxFixtureOrgID))
		}
		// Qualified runtime/network adapters are intentionally absent until validated.
		var apiSandboxOrchestrator *sandboxes.APIOrchestrator
		var runnerEnrollment *sandboxes.RunnerEnrollmentService
		var runnerQualification *sandboxes.RunnerQualificationService
		var moduleClose func() error
		sandboxAvailable := func() bool { return fixtureAvailable }
		var sandboxWake func()
		if cfg.SandboxRuntimeConfigFile != "" {
			runtimeConfig, runtimeErr := sandboxes.LoadAPIWorkerConfig(cfg.SandboxRuntimeConfigFile)
			if runtimeErr != nil {
				return sandboxModule{}, runtimeErr
			}
			var runtimeClient *sandboxes.WorkerRPCClient
			if runtimeConfig.Enrollment != nil {
				enrollmentConfig := *runtimeConfig.Enrollment
				enrollmentConfig.ModuleState = cfg.SandboxModuleState()
				if enrollmentConfig.DistributionFile != "" {
					enrollmentConfig, runtimeErr = sandboxes.LoadRunnerDistributionConfig(enrollmentConfig.DistributionFile, enrollmentConfig)
				}
				if runtimeErr == nil && enrollmentConfig.WorkloadImageDeliveryFile != "" {
					enrollmentConfig, runtimeErr = sandboxes.LoadRunnerWorkloadImageDeliveryConfig(enrollmentConfig.WorkloadImageDeliveryFile, enrollmentConfig)
				}
				// All issuer paths are explicit CP deployment inputs. The machine receives
				// only public CA/certificate material; no issuer key enters the API plan.
				var issuer *sandboxrunner.Issuer
				if runtimeErr == nil {
					issuer, runtimeErr = sandboxes.LoadRemoteWorkerIssuer(*runtimeConfig.Remote)
				}
				if runtimeErr == nil {
					runnerEnrollment, runtimeErr = sandboxes.NewRunnerEnrollmentService(sandboxStore, runtimeConfig.Binding, enrollmentConfig, issuer)
				}
				if runtimeErr == nil {
					runnerQualification, runtimeErr = sandboxes.NewRunnerQualificationService(sandboxStore, runnerEnrollment, runtimeConfig.Binding)
				}
				if runtimeErr == nil {
					runnerEnrollment.WithNativeProofVerifier(runnerQualification).WithQualificationTrialValidator(runnerQualification)
					sandboxStore.WithRunnerAvailability(runnerEnrollment.RuntimeReady).WithRunnerAdmission(runnerEnrollment.BindSandboxAdmission)
					runtimeClient, runtimeErr = runtimeConfig.EnrollmentClient(runnerQualification)
				}
			} else {
				runtimeClient, runtimeErr = runtimeConfig.Client()
			}
			if runtimeErr == nil {
				moduleClose = runtimeClient.Close
			}
			if runtimeErr == nil {
				// Client close is owned by the module lifecycle.
				apiSandboxOrchestrator, runtimeErr = sandboxes.NewAPIOrchestrator(sandboxStore, runtimeConfig.Binding, runtimeClient, nodeSvc, sealer)
			}
			if runtimeErr != nil {
				if moduleClose != nil {
					_ = moduleClose()
				}
				return sandboxModule{}, runtimeErr
			}
			if cfg.SandboxModuleState() != "draining" {
				if runtimeErr = apiSandboxOrchestrator.ConfigureInitialCreate(runtimeConfig.InitialCreate); runtimeErr != nil {
					_ = moduleClose()
					return sandboxModule{}, runtimeErr
				}
			}
			sandboxAvailable = func() bool {
				checkTimeout := 300 * time.Millisecond
				if runtimeConfig.Remote != nil {
					checkTimeout = 3 * time.Second
				}
				checkCtx, cancel := context.WithTimeout(context.Background(), checkTimeout)
				defer cancel()
				return runtimeConfig.Binding.Validate() == nil && (runtimeConfig.Binding.Persistent() || time.Now().Before(runtimeConfig.Binding.ExpiresAt)) && runtimeClient.CheckBinding(checkCtx, runtimeConfig.Binding) == nil
			}
			sandboxWake = apiSandboxOrchestrator.Wake
			if runnerQualification != nil {
				runnerQualification.WithWake(sandboxWake)
			}
		}

		m := sandboxModule{enrollment: runnerEnrollment, qualification: runnerQualification, store: sandboxStore, available: sandboxAvailable, wake: sandboxWake, close: moduleClose}
		if apiSandboxOrchestrator != nil {
			m.run = apiSandboxOrchestrator.Run
		}
		return m, nil
	})
	if err != nil {
		logger.Error("sandbox_module_configuration_invalid", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	if module.close != nil {
		defer module.close()
	}
	sandboxDeps := module.deps()

	ipsecStore := ipsec.NewConnectionStore(pool)
	ipsecStore.ConfigureRuntimePolicy(policy.IPsecRuntimePolicyCompiler(func() bool { return licenceMgr.Has(licence.FeatFQDNResources, time.Now()) }))
	connectivityStore := connectivity.NewStore(pool, sealer).WithIssuanceLimits(relayLimits)
	// Invalid console URLs must not erase the app-domain isolation constraint.
	consoleHost := ""
	if u, parseErr := url.Parse(cfg.AppBaseURL); parseErr == nil && (u.Scheme == "http" || u.Scheme == "https") && u.User == nil {
		consoleHost = u.Hostname()
	}
	domainSettings := appdomains.New(pool, appdomains.Config{PortalURL: cfg.AppBaseURL, AppBaseDomain: cfg.AppAccessBaseDomain})
	// SA-UI-1: the env only seeds the installation setting; TUNNEX_SERVER_ACCESS_LOCKED is an operator hard-off.
	terminalSvc := serveraccess.New(pool, sessions, sealer, os.Getenv("TUNNEX_SERVER_ACCESS_ENABLED") == "true").WithInstallationLock(os.Getenv("TUNNEX_SERVER_ACCESS_LOCKED") == "true")
	if err := terminalSvc.Boot(context.Background()); err != nil {
		logger.Error("terminal_boot_failed")
		os.Exit(1)
	}
	beamSvc := beam.New(pool, beam.Config{BaseDomain: cfg.BeamBaseDomain, ProxyURL: cfg.BeamProxyURL, AppAccessBaseDomain: cfg.AppAccessBaseDomain, PortalURL: cfg.AppBaseURL, DomainReady: cfg.BeamDomainReady, RestoreMarker: cfg.AppAccessRestoreMarker, DevelopmentAllowLoopback: beamDevelopmentLoopback, DevelopmentPublicCA: beamDevelopmentCA}, agentCA, sessions)
	if beamSvc.ReadinessConfigurationError() != nil {
		logger.Error("beam_probe_trust_invalid")
		os.Exit(1)
	}
	appAccessSvc := appaccess.NewService(pool, appaccess.Config{AppBaseDomain: cfg.AppAccessBaseDomain, ConsoleURL: cfg.AppBaseURL, ConsoleHosts: []string{consoleHost}}).WithDomainProvider(domainSettings).WithSessionAuthority(sessions, appaccess.NewAppSessionStore(sessions.Client()), sealer, func(ctx context.Context, user uuid.UUID) (bool, error) {
		if !apphttp.NewMfaEnforceEdition() {
			return false, nil
		}
		return mfaSvc.IsEnrollmentGated(ctx, user)
	})
	appAccessSvc.WithMFAEnrollmentChecker(mfaSvc.HasConfirmedTOTP)
	appEvents := appaccess.NewEventProducer(pool)
	defer appEvents.Close()
	appAccessSvc.WithEventProducer(appEvents)
	vaultSvc := vault.New(pool, sealer)
	// AI-SEC-2: one set of MCP services for the public API and for the gateway decision path, so both read
	// the same policy, approvals and activity. The rate limiter counts in Redis, shared by every replica.
	mcpOAuthSvc := mcpoauth.New(systemQueries, sealer, sessions.Client(), cfg.AppBaseURL)
	mcpToolPolicySvc := mcptoolpolicy.New(pool)
	mcpToolApprovalSvc := mcptoolapproval.New(pool)
	mcpDecisionSvc := mcpdecision.New(pool, mcpToolPolicySvc, mcpToolApprovalSvc, mcpOAuthSvc, mcpdecision.NewRedisLimiter(sessions.Client()), logger)
	router, err := apphttp.NewRouter(logger, apphttp.Deps{
		AppDomains:                 domainSettings,
		Sandboxes:                  sandboxDeps.Sandboxes,
		SandboxModuleState:         sandboxDeps.SandboxModuleState,
		SandboxProvisioningReady:   sandboxDeps.SandboxProvisioningReady,
		SandboxSkillsReady:         sandboxDeps.SandboxSkillsReady,
		SandboxWake:                sandboxDeps.SandboxWake,
		SandboxRunnerEnrollment:    sandboxDeps.SandboxRunnerEnrollment,
		SandboxRunnerQualification: sandboxDeps.SandboxRunnerQualification,
		IPsecStatus:                ipsecStore,
		IPsecRuntime:               ipsecStore,
		IPsecEligibility:           ipsecStore,
		IPsecConnections:           ipsecStore,
		IPsecProviders:             ipsecStore,
		IPsecSealer:                sealer,
		IPsecSettings:              ipsec.NewSettingsStore(pool),
		System:                     systemQueries,
		AICredentials:              aiCredentials,
		AIWorkloads:                aiWorkloads,
		AIStaticKeys:               aiStaticKeys,
		AIInternal:                 aiInternal,
		AIPolicies:                 aiPolicies,
		AIEngineInstalled:          cfg.AIBootstrapInstalled,
		AIAllowPrivateHTTP:         cfg.AIAllowPrivateHTTP,
		AITransport:                aitransport.New(pool),
		AIAdapter:                  aiAdapter,
		AgentRuntimePool:           pool,
		AgentRuntimeOptIn: agentruntime.OrganizationOptIn(systemQueries, func() bool {
			return licenceMgr.Evaluate(time.Now()).Tier != licence.TierCommunity
		}),
		AgentRuntimeNotify:    pushHub,
		AlertPublisher:        alertPublisher,
		AlertConfig:           alerts.NewConfigService(pool, sealer, mailer).WithConsole(cfg.AppBaseURL, !cfg.AppBaseURLLooksLocal()),
		Licence:               licenceMgr,
		Orgs:                  tenancy.NewService(pool).WithLicence(licenceMgr),
		CliAuth:               cliAuthSvc,
		Machine:               machineAuthSvc,
		Auth:                  authSvc,
		Members:               membersSvc,
		Invites:               invites.NewService(pool, mailer, cfg.AppBaseURL, logger),
		Nodes:                 nodeSvc,
		Devices:               deviceSvc,
		Connectivity:          connectivityStore,
		Ovpn:                  ovpnSvc,
		Sites:                 siteSvc,
		K8s:                   k8sSvc,
		Sessions:              sessions,
		Mfa:                   mfaSvc,
		MCPOAuth:              mcpOAuthSvc,
		MCPToolPolicy:         mcpToolPolicySvc,
		MCPToolApproval:       mcpToolApprovalSvc,
		MCPDecision:           mcpDecisionSvc,
		WorkflowProvenance:    workflowprovenance.New(pool),
		SSO:                   apphttp.NewSSOPort(pool, sealer, sessions.Client(), cfg.AppBaseURL, licenceMgr, logger),
		Policy:                apphttp.NewPolicyPortWithFQDN(pool, pushHub, licenceMgr),
		ServerAccess:          terminalSvc,
		Vault:                 vaultSvc,
		AppAccess:             appAccessSvc,
		Beam:                  beamSvc,
		FQDNResources:         fqdnresources.New(pool),
		FQDNSettingNotify:     fqdnInvalidator,
		AgentTemplates:        apphttp.NewAgentTemplatePort(pool, deviceSvc),
		AgentAccess:           apphttp.NewAgentAccessPort(pool, deviceSvc),
		AccessLog:             apphttp.NewAccessLogPort(pool, flowHealth),
		AccessEventRetention:  retentionSvc,
		AuditLogRetention:     auditRetentionSvc,
		IdpSync:               idpSyncPort,
		DeviceApprovalEnabled: apphttp.NewDeviceApprovalEdition(),
		DeviceHealthEnabled:   apphttp.NewDeviceHealthEdition(),
		MfaEnforceEnabled:     apphttp.NewMfaEnforceEdition(),
		CookieSecure:          cfg.CookieSecure,
		TrustedProxies:        cfg.TrustedProxies,
		AppBaseURL:            cfg.AppBaseURL,
		GatewayControlURL:     cfg.GatewayControlURL,
		NodeAgentImage:        cfg.NodeAgentImage,
		ReleaseStatus:         releaseStatus,
		ReleaseBootstrap:      releaseBootstrap,
		ReleaseStatusProvider: releaseStatusProvider,
		ReleaseRefresh:        releaseRefresh,
		HostUpgrade:           hostUpgradeSvc,
		BackupCloud:           backupcloud.NewService(systemQueries, sealer, backupcloud.AllowInsecureLoopback()),
		SMTPConfigured:        mailReady,
		EmailSettings:         emailSettings,
		PasswordPolicy:        passwordpolicy.New(pool),
		DatabaseStatus:        databaseStatus,
		CORSAllowedOrigins:    cfg.CORSAllowedOrigins,
		AuthFn:                apphttp.SessionAuth(sessions, sqlc.New(pool)),
		BearerFn:              apphttp.BearerAuth(sqlc.New(pool)),
		MachineFn:             apphttp.MachineAuth(sqlc.New(pool)), // S10.2: `tnxm_` machine credential (GitOps operator)
	})
	if err != nil {
		logger.Error("router_init_failed", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	if stopReleasePoll != nil {
		defer stopReleasePoll()
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// mTLS agent control channel (separate listener; client certs verified vs CA).
	agentCh := apphttp.NewAgentChannel(nodeSvc, agentCA, pushHub, logger)
	agentCh.SetServerAccess(terminalSvc)
	agentCh.SetPolicyReportNotify(module.wake)
	agentCh.SetAppAccessConnector(appAccessSvc, licenceMgr)
	// AA-EN-1 E5: following gateways learn the proxy endpoint over this channel.
	// A bad value disables delivery (gateways keep their own setting); it never
	// stops the control plane.
	if endpoint, err := apphttp.NewAppProxyEndpointWithBind(os.Getenv("TUNNEX_APP_PROXY_GATEWAY_PORT"), os.Getenv("TUNNEX_APP_PROXY_GATEWAY_HOST"), os.Getenv("TUNNEX_APP_PROXY_GATEWAY_BIND_IP"), os.Getenv("TUNNEX_APP_ACCESS_LOCKED") == "true"); err != nil {
		logger.Error("app_access_gateway_endpoint_refused", slog.String("remedy", "set TUNNEX_APP_PROXY_GATEWAY_PORT to 1-65535 and TUNNEX_APP_PROXY_GATEWAY_HOST to a bare hostname or IP address, and TUNNEX_APP_PROXY_GATEWAY_BIND_IP to an IP address"))
	} else {
		agentCh.SetAppProxyEndpoint(endpoint, func(ctx context.Context, org uuid.UUID) (bool, error) {
			// Only the organization feature flag; domain readiness stays with the
			// publication checks (a settings save is not readiness proof).
			settings, err := sqlc.New(pool).GetAppAccessSettings(ctx, org)
			return settings.Enabled, err
		})
	}
	defer agentCh.CloseAppAccessConnector()
	agentCh.SetIPsecRuntime(ipsecStore, sealer)
	agentCh.SetConnectivityStore(connectivityStore)
	agentCh.SetVPNInference(aiAdapter, aiPolicies)
	agentCh.SetVPNHTTPTransport(aitransport.New(pool))
	if aiInternal != nil {
		agentCh.SetAIInternal(aiInternal, aiAdapter)
		aiInternal.SetKick(agentCh.NotifyNode)
	}
	agentCh.SetMCPDecision(mcpDecisionSvc)
	// S20.3a P2: ownership deliveries are a durable, private mTLS mailbox.
	// Attaching the store starts no scheduler and does not issue work; old agents
	// omit the capability header and retain their existing desired-state path.
	// Only the later default-off, leader-fenced runtime can create v3 handoff
	// deliveries, while v1/v2 polling remains wire-compatible.
	poolVIPOwnershipStore := nodes.NewPostgresPoolVIPOwnershipDeliveryStore(pool)
	agentCh.SetPoolVIPOwnershipDeliveryStore(poolVIPOwnershipStore)
	// S20.3b P3: ordinary-base authority is delivered and acknowledged on the
	// same authenticated mailbox. Merely attaching the durable store is inert;
	// issuance remains gated by the default-off HA activation coordinator.
	baseAuthorityStore := nodes.NewPostgresKubernetesOwnershipBaseAuthorityStore(pool)
	agentCh.SetKubernetesOwnershipBaseAuthorityStore(baseAuthorityStore)
	agentCh.SetK8sServiceUIDObservationStore(nodes.NewPostgresK8sServiceUIDObservationStore(pool))
	agentCh.SetK8sServiceInventoryStore(nodes.NewPostgresK8sServiceInventoryStore(pool))
	// K8N-4: each new Service report applies the organization's namespace rules.
	agentCh.SetK8sServiceInventoryAccepted(k8sSvc.ReconcileNamespaceRulesForOrg)
	// S7.5.1 flow-event ingest: the PG hot-window (queryable access-event store), wired onto the
	// SAME mTLS channel (node identity = client cert). (S7.5.1b) the JSONL on-disk source-of-truth
	// + verbatim export are DEFERRED — v1 is PG-only.
	retentionStop := make(chan struct{})
	fq := sqlc.New(pool)
	agentCh.SetFlowIngester(accesslog.NewIngester(pool, accesslog.SQLGrantResolver{Q: fq}, accesslog.SQLDeviceResolver{Q: fq}, flowHealth, nil))
	// D3 retention sweep: without this loop access_events grows unbounded and exhausts the DB
	// disk. The elected scheduler polls for tenants whose own cleanup interval is due; each
	// claimed run snapshots its policy, records durable progress, and deletes in bounded batches.
	// S11 D4: scheduler leadership. N replicas all SERVE; exactly one TICKS. The election is a Postgres
	// session-scoped advisory lock, so a dead leader's lock is released by the database itself — no TTL, no
	// clock comparison, and two leaders are impossible by construction (the safe failure direction: a gap
	// with nothing ticking, never a double failover promotion or a double CRL rebuild).
	// The elector's context is cancelled at shutdown BEFORE pool.Close() (deferred at startup, so it runs
	// last): leadership holds a dedicated connection for its whole duration, and pgxpool.Close blocks until
	// every acquired connection is released. Cancel-then-close is therefore the required order, and getting
	// it backwards deadlocks shutdown — found by a test that hung on exactly that.
	electorCtx, stopElector := context.WithCancel(context.Background())
	go terminalSvc.Run(electorCtx)
	if module.run != nil {
		go func() {
			err := module.run(electorCtx, func(id uuid.UUID, failure error) {
				logger.LogAttrs(electorCtx, slog.LevelWarn, "sandbox_runtime_reconcile_pending", sandboxes.ReconcileLogAttrs(id, failure)...)
			})
			if err != nil && electorCtx.Err() == nil {
				logger.Warn("sandbox_runtime_worker_unavailable")
			}
		}()
	}

	defer stopElector()
	go elector.Run(electorCtx, pool, logger)
	go databaseMonitor.Run(electorCtx)
	if aiPolicies != nil {
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-electorCtx.Done():
					return
				case <-ticker.C:
					if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
						continue
					}
					workCtx, cancel := context.WithTimeout(electorCtx, 20*time.Second)
					if aiPolicies.ReconcilePending(workCtx, 16) != nil {
						logger.Warn("ai_gateway_reconcile_incomplete")
					}
					cancel()
					if aiWorkloads != nil {
						workloadCtx, workloadCancel := context.WithTimeout(electorCtx, 20*time.Second)
						if aiWorkloads.Maintain(workloadCtx, 64) != nil {
							logger.Warn("ai_workload_maintenance_incomplete")
						}
						if aiStaticKeys != nil && aiStaticKeys.Maintain(workloadCtx, 64, staticKeyExpiryAlerts(alertPublisher)) != nil {
							logger.Warn("ai_static_key_maintenance_incomplete")
						}
						workloadCancel()
					}
				}
			}
		}()
	}

	// AI-READY-1 request log: every replica writes its own queue; the leader
	// fills tokens and cost from the engine and prunes by retention.
	if aiRequestLog != nil {
		go aiRequestLog.Run(electorCtx)
		go func() {
			enrich := time.NewTicker(aigateway.RequestLogEnrichTick)
			prune := time.NewTicker(aigateway.RequestLogRetentionTick)
			defer enrich.Stop()
			defer prune.Stop()
			for {
				select {
				case <-electorCtx.Done():
					return
				case <-enrich.C:
					if !elector.IsLeader() {
						continue
					}
					workCtx, cancel := context.WithTimeout(electorCtx, 30*time.Second)
					if _, err := aiRequestLog.Enrich(workCtx); err != nil {
						logger.Warn("ai_request_log_enrich_incomplete")
					}
					cancel()
				case <-prune.C:
					if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
						continue
					}
					workCtx, cancel := context.WithTimeout(electorCtx, 2*time.Minute)
					if deleted, more, err := aiRequestLog.Prune(workCtx); err != nil {
						logger.Warn("ai_request_log_retention_failed")
					} else if deleted > 0 {
						logger.Info("ai_request_log_retention_run", slog.Int64("deleted", deleted), slog.Bool("more_pending", more))
					}
					cancel()
				}
			}
		}()
	}
	// AI-READY-1: leader-only, bounded AI cost maintenance every five minutes:
	// operator model prices converge on the engine, and daily cost limits
	// raise their 50/80/100% alerts once per subject and UTC day.
	if aiPolicies != nil {
		go func() {
			ticker := time.NewTicker(aigateway.BudgetAlertInterval)
			defer ticker.Stop()
			for {
				select {
				case <-electorCtx.Done():
					return
				case <-ticker.C:
					if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
						continue
					}
					workCtx, cancel := context.WithTimeout(electorCtx, 2*time.Minute)
					if _, err := aiPolicies.ReconcileAllModelPrices(workCtx, 50); err != nil {
						logger.Warn("ai_model_price_reconcile_incomplete")
					}
					if result, err := aiPolicies.EvaluateBudgetAlerts(workCtx, 500); err != nil {
						logger.Warn("ai_budget_alerts_incomplete")
					} else if result.Published > 0 || result.Skipped > 0 || result.MorePending {
						logger.Info("ai_budget_alerts", slog.Int("subjects", result.Subjects), slog.Int("published", result.Published), slog.Int("skipped", result.Skipped), slog.Bool("more_pending", result.MorePending))
					}
					cancel()
				}
			}
		}()
	}

	// S20.3b P3: the deployment composition gate defaults OFF independently of
	// organization settings. The base compiler deliberately does not stamp node
	// liveness; authority preparation for a disconnected standby is not a report.
	handoffBase := nodes.HandoffBaseStateSourceFunc(func(ctx context.Context, orgID, nodeID uuid.UUID) (nodes.DesiredState, error) {
		// Match HTTP desired-state fetch-gap ordering: a notification during
		// compilation must remain visible to the following watch.
		version := pushHub.Version(nodeID)
		node, err := sqlc.New(pool).GetNodeForOrg(ctx, sqlc.GetNodeForOrgParams{ID: nodeID, OrgID: orgID})
		if err != nil {
			return nodes.DesiredState{}, err
		}
		state, err := nodeSvc.HandoffBaseState(ctx, node)
		if err != nil {
			return nodes.DesiredState{}, err
		}
		state.Version = version
		return state, nil
	})
	handoffComposition, err := nodes.NewHandoffSchedulerProductionComposition(cfg.K8sHAEnabled, pool, elector, nodeSvc, k8sSvc, poolVIPOwnershipStore, handoffBase, baseAuthorityStore)
	if err != nil {
		logger.Error("k8s_handoff_composition_failed", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	k8sSvc.SetHAOperatorStatusSource(nodes.NewHandoffHAOperatorStatusSource(
		handoffComposition.Runtime,
		nodes.NewPostgresHandoffOperatorStatusProjection(pool, nodeSvc, nodes.HandoffOperatorStatusProjectionConfig{
			ReportFreshness: time.Minute, ObservationFreshness: time.Minute,
		}),
	))
	if !cfg.K8sHAEnabled && handoffComposition.Runtime.Status().State != nodes.HandoffSchedulerDisabled {
		logger.Error("k8s_handoff_default_off_invariant_failed")
		os.Exit(1)
	}
	if cfg.K8sHAEnabled {
		if !handoffComposition.Activation.Start(electorCtx) {
			logger.Error("k8s_ha_activation_start_failed")
			os.Exit(1)
		}
		if status := handoffComposition.Runtime.Start(electorCtx); status.State == nodes.HandoffSchedulerBlocked || status.State == nodes.HandoffSchedulerDisabled {
			logger.Error("k8s_handoff_scheduler_start_failed", slog.Any("status", status))
			os.Exit(1)
		}
	}
	// FQDN resolution is deliberately a selected Site+Gateway transport. The
	// durable mailbox rides the existing authenticated agent-pull channel: it
	// never substitutes a public/control-plane resolver, and it wakes only the
	// selected gateway after the request transaction commits. Like all writing
	// schedulers, only the confirmed leader ticks it and shutdown cancels any
	// bounded DNS attempt.
	fqdnCtx, stopFQDNScheduler := context.WithCancel(electorCtx)
	fqdnStore := fqdnresolver.NewPostgresStore(pool).WithAfterCommit(fqdnresolver.Hooks{
		Audit:  fqdnresolver.NewPostgresAudit(pool),
		Policy: fqdnInvalidator,
	})
	fqdnMailbox := fqdnresolver.NewPostgresGatewayDNSMailbox(pool).WithNotifier(agentCh)
	agentCh.SetGatewayDNSMailbox(fqdnMailbox)
	fqdnScheduler := fqdnresolver.NewScheduler(
		fqdnStore,
		fqdnresolver.NewGatewayDNSRPCTransport(fqdnMailbox),
		fqdnresolver.SchedulerConfig{MayTick: func() bool {
			return elector.IsLeader() && elector.ConfirmLeader(fqdnCtx, pool)
		}},
	)
	fqdnScheduler.Start(fqdnCtx, nil)

	go func() {
		t := time.NewTicker(accesslog.RetentionSchedulerPollInterval)
		defer t.Stop()
		for {
			select {
			case <-retentionStop:
				return
			case <-t.C:
				// S13.1 review #2/#3: gate cheaply, CONFIRM against Postgres, and derive the work context from
				// electorCtx so losing leadership cancels work in flight. Previously every tick used
				// context.Background(), so an ex-leader kept writing for minutes after the lock had moved.
				if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
					continue
				}
				sctx, scancel := context.WithTimeout(electorCtx, 2*time.Minute)
				orgs, err := retentionSvc.ListDueOrganizations(sctx, 100)
				if err != nil {
					logger.Error("flowlog_retention_due_list_failed", slog.String("error", dbcheck.LogError(err)))
					scancel()
					continue
				}
				for _, orgID := range orgs {
					run, claimed, runErr := retentionSvc.RunScheduled(sctx, orgID)
					if runErr != nil {
						logger.Error("flowlog_retention_run_failed", slog.String("org_id", orgID.String()), slog.String("error", dbcheck.LogError(runErr)))
						continue
					}
					if claimed {
						logger.Info("flowlog_retention_run", slog.String("org_id", orgID.String()), slog.Int64("deleted", run.DeletedRows), slog.Int("batches", int(run.Batches)), slog.Bool("more_pending", run.MorePending))
					}
				}
				scancel()
			}
		}
	}()
	// AI-SEC-2: MCP tool activity retention and the expiry of unanswered step-up requests, behind the
	// same leader fence. Deletes are bounded batches; a pass that could not finish continues next tick.
	go func() {
		t := time.NewTicker(mcpdecision.ActivityRetentionInterval)
		defer t.Stop()
		for {
			select {
			case <-retentionStop:
				return
			case <-t.C:
				if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
					continue
				}
				sctx, scancel := context.WithTimeout(electorCtx, 2*time.Minute)
				result, err := mcpDecisionSvc.Sweep(sctx)
				if err != nil {
					logger.Error("mcp_activity_retention_failed", slog.String("error", dbcheck.LogError(err)))
				} else if result.DeletedRows > 0 || result.ExpiredApprovals > 0 {
					logger.Info("mcp_activity_retention_run", slog.Int64("deleted", result.DeletedRows), slog.Int("expired_approvals", result.ExpiredApprovals), slog.Int("organizations", result.Organizations), slog.Bool("more_pending", result.MorePending))
				}
				scancel()
			}
		}
	}()
	// Other audit categories keep their original retain-forever behavior until an
	// organization explicitly saves a bounded policy. The same leader fence as
	// the access-event scheduler ensures exactly one replica claims durable runs.
	go func() {
		t := time.NewTicker(auditretention.RetentionSchedulerPollInterval)
		defer t.Stop()
		for {
			select {
			case <-retentionStop:
				return
			case <-t.C:
				if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
					continue
				}
				sctx, scancel := context.WithTimeout(electorCtx, 2*time.Minute)
				orgs, err := auditRetentionSvc.ListDueOrganizations(sctx, 100)
				if err != nil {
					logger.Error("audit_log_retention_due_list_failed", slog.String("error", dbcheck.LogError(err)))
					scancel()
					continue
				}
				for _, orgID := range orgs {
					run, claimed, runErr := auditRetentionSvc.RunScheduled(sctx, orgID)
					if runErr != nil {
						logger.Error("audit_log_retention_run_failed", slog.String("org_id", orgID.String()), slog.String("error", dbcheck.LogError(runErr)))
						continue
					}
					if claimed {
						logger.Info("audit_log_retention_run", slog.String("org_id", orgID.String()), slog.Int64("deleted", run.DeletedRows), slog.Int("batches", int(run.Batches)), slog.Bool("more_pending", run.MorePending))
					}
				}
				scancel()
			}
		}
	}()
	// VAULT-UX-1 V18: quick-generate idempotency rows older than 30 days are pruned hourly, in batches, by
	// the leader only. Saved passwords are never touched.
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-retentionStop:
				return
			case <-t.C:
				if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
					continue
				}
				sctx, scancel := context.WithTimeout(electorCtx, 2*time.Minute)
				for i := 0; i < 10; i++ {
					n, err := vaultSvc.PruneQuickRequests(sctx, vault.QuickRequestRetention, 5000)
					if err != nil {
						logger.Error("vault_quick_request_prune_failed", slog.String("error", dbcheck.LogError(err)))
						break
					}
					if n > 0 {
						logger.Info("vault_quick_request_pruned", slog.Int64("deleted", n))
					}
					if n < 5000 {
						break
					}
				}
				scancel()
			}
		}
	}()
	// Fixed App Access grant retention is separate from organization-configured
	// retention. Confirm leadership before claims and bound each pass by the shutdown context.
	go func() {
		t := time.NewTicker(appaccess.GrantRetentionSchedulerPollInterval)
		defer t.Stop()
		for {
			select {
			case <-retentionStop:
				return
			case <-t.C:
				if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
					continue
				}
				sctx, scancel := context.WithTimeout(electorCtx, 2*time.Minute)
				orgs, err := appAccessSvc.ListRetentionDueOrganizations(sctx, 100)
				if err != nil {
					logger.Error("app_access_retention_due_list_failed", slog.String("error", dbcheck.LogError(err)))
					scancel()
					continue
				}
				for _, orgID := range orgs {
					if sctx.Err() != nil {
						break
					}
					if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
						break
					}
					run, claimed, runErr := appAccessSvc.RunRetentionScheduled(sctx, orgID)
					if runErr != nil {
						logger.Error("app_access_retention_run_failed", slog.String("org_id", orgID.String()), slog.String("error", dbcheck.LogError(runErr)))
						continue
					}
					if claimed {
						logger.Info("app_access_retention_run", slog.String("org_id", orgID.String()), slog.String("run_id", run.ID.String()), slog.Int64("grants_deleted", run.GrantsDeleted), slog.Int64("audits_deleted", run.AuditsDeleted), slog.Int("batches", int(run.Batches)), slog.Bool("more_pending", run.MorePending))
					}
				}
				scancel()
			}
		}
	}()
	// S13.1 (review #5): sweep spent and expired re-key challenges. node_rekey_challenges is written by an
	// UNAUTHENTICATED endpoint — one row per challenge request, for any serial asked about, valid or not — and
	// migration 0058's own comment plus its expires_at index describe pruning that no code performed. Without this
	// loop the table grows until the Postgres volume fills, which is the same failure the flow-log retention sweep
	// above exists to prevent, on a table an attacker can write to directly.
	//
	// Leader-gated like every other tick (D4): pruning twice is harmless, but there is no reason to spend two
	// replicas on it, and gating keeps "exactly one ticks" true of the whole set rather than most of it.
	//
	// Consumed rows are retained for an hour past expiry by the query itself, deliberately: a replayed nonce must
	// keep failing as SPENT rather than becoming unknown, or the log loses the distinction between an attack and a
	// typo.
	go func() {
		t := time.NewTicker(15 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-retentionStop:
				return
			case <-t.C:
				// Same as the sweep above — and this tick is one I added in S13.1 by copying the defective
				// context.Background() pattern from its neighbour without checking what it inherited.
				if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
					continue
				}
				sctx, scancel := context.WithTimeout(electorCtx, time.Minute)
				if n, err := fq.DeleteExpiredRekeyChallenges(sctx); err != nil {
					logger.Error("rekey_challenge_sweep_failed", slog.String("error", dbcheck.LogError(err)))
				} else if n > 0 {
					logger.Info("rekey_challenge_sweep", slog.Int64("deleted", n))
				}
				scancel()
			}
		}
	}()

	// S8.6 hub-HA failover tick: read member freshness → derive the active hub order → on a change, persist
	// (atomic generation bump) + audit + let the ordinary compile+push carry it. Rides the same
	// ticker-goroutine pattern as the retention sweep; a no-op for orgs without a multi-member hub set.
	go func() {
		t := time.NewTicker(nodes.FailoverTickInterval)
		defer t.Stop()
		for {
			select {
			case <-retentionStop:
				return
			case <-t.C:
				// The FAILOVER tick is where two writers hurt most: its hysteresis counters are PER-PROCESS, so
				// two leaders compute DIFFERENT demoted sets and write contradictory promotion/failback audits
				// for the same org. Confirm against Postgres (IsLeader alone can be up to RetryInterval stale),
				// and run on electorCtx so losing the lock mid-walk cancels the walk instead of letting an
				// ex-leader keep bumping generations for minutes.
				if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
					continue
				}
				sctx, scancel := context.WithTimeout(electorCtx, 2*time.Minute)
				if err := nodeSvc.RunFailoverTick(sctx); err != nil {
					logger.Error("failover_tick_failed", slog.String("error", dbcheck.LogError(err)))
				}
				scancel()
			}
		}
	}()
	// S9.1 Slice 5 (D-S9.5-1a): the scheduled CRL refresh — regenerate every OVPN-enabled org's CRL well
	// inside CRLValidity (30d) so no CRL ever EXPIRES (an expired CRL can fail-OPEN, silently un-revoking a
	// fleet). A content no-op when nothing changed — just a fresh nextUpdate + bumped number. 12h << 30d.
	go func() {
		t := time.NewTicker(12 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-retentionStop:
				return
			case <-t.C:
				if !elector.IsLeader() || !elector.ConfirmLeader(electorCtx, pool) {
					continue
				}
				sctx, scancel := context.WithTimeout(electorCtx, 5*time.Minute)
				if orgs, err := sqlc.New(pool).ListOVPNEnabledOrgs(sctx); err != nil {
					logger.Error("ovpn_crl_refresh_list_failed", slog.String("error", dbcheck.LogError(err)))
				} else {
					for _, org := range orgs {
						if err := ovpnSvc.RebuildCRL(sctx, org); err != nil {
							logger.Error("ovpn_crl_refresh_failed", slog.String("org_id", org.String()), slog.String("error", dbcheck.LogError(err)))
						}
					}
				}
				scancel()
			}
		}
	}()
	// S7.5.2 IdP-group sync poller (enterprise; no-op in the open build). Reconciles mapped
	// directory groups every ~10min. Cancelled on shutdown.
	pollCtx, pollCancel := context.WithCancel(context.Background())
	// ONE DEFINITION of "may I tick" (S13.1 review #10). The documented invariant is "N replicas serve, exactly one
	// ticks" — and it was false of the whole set: three periodic WRITERS (IdP group sync, grant expiry, health
	// staleness) ran un-gated on every replica, so a reader reasoning about the invariant reasoned about the wrong
	// deployment. Cheap flag first, then confirm against Postgres, because IsLeader alone can be stale for up to
	// RetryInterval.
	mayTick := func() bool { return elector.IsLeader() && elector.ConfirmLeader(electorCtx, pool) }
	// F11 drains the durable alert outbox only from the elected writer. Delivery
	// rows are claimed before outbound I/O, so serving replicas may all accept
	// configuration while exactly one process sends a subscribed notification.
	alertDispatcher := alerts.NewDispatcher(sqlc.New(pool), alerts.NewWebhookSender(sealer, mailer).WithConsole(cfg.AppBaseURL, !cfg.AppBaseURLLooksLocal()))
	alertOrganizations := func(ctx context.Context) ([]uuid.UUID, error) {
		orgs, err := sqlc.New(pool).ListOrganizations(ctx)
		if err != nil {
			return nil, err
		}
		ids := make([]uuid.UUID, 0, len(orgs))
		for _, org := range orgs {
			ids = append(ids, org.ID)
		}
		return ids, nil
	}
	productAlertConditions := []*alerts.ProductConditionScanner{
		// OBS-ALERT-1 D1: agent conditions are recorded and resolved like every other product condition.
		alerts.NewScopedProductConditionScanner(alerts.NewAgentProductHealthSource(alerts.NewPostgresConditionStore(pool), alertOrganizations), alertPublisher, alerts.AgentKeys()),
		alerts.NewScopedProductConditionScanner(alerts.NewNodeProductHealthSource(pool, nodeSvc), alertPublisher, alerts.GatewaySiteKeys()),
		alerts.NewScopedProductConditionScanner(alerts.NewDeviceProductHealthSource(pool), alertPublisher, alerts.DeviceKeys()),
		alerts.NewScopedProductConditionScanner(alerts.NewKubernetesProductHealthSource(pool, nodeSvc), alertPublisher, alerts.KubernetesKeys()),
		// BKP-UX-3 D10: the deployment's backups, for the deployment administrators' organizations.
		alerts.NewScopedProductConditionScanner(alerts.NewBackupHealthSource(hostUpgradeSvc.BackupIndex, alerts.NewPostgresBackupAlertStore(pool)), alertPublisher, alerts.BackupConditionKeys()),
	}
	backupRestoreNotifier := alerts.NewBackupRestoreNotifier(hostUpgradeSvc.BackupIndex, alerts.NewPostgresBackupAlertStore(pool), alertPublisher)
	go func() {
		t := time.NewTicker(alerts.DispatchInterval)
		defer t.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-t.C:
				if !mayTick() {
					continue
				}
				ctx, cancel := context.WithTimeout(electorCtx, 2*time.Minute)
				if err := alertDispatcher.RunOnce(ctx); err != nil {
					logger.Error("alert_delivery_tick_failed", slog.String("error", dbcheck.LogError(err)))
				}
				cancel()
			}
		}
	}()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-t.C:
				if !mayTick() {
					continue
				}
				ctx, cancel := context.WithTimeout(electorCtx, time.Minute)
				// OBS-ALERT-1 D2: one-off signals leave the active list when their time has passed.
				if _, err := alertPublisher.CloseExpiredOccurrences(ctx); err != nil {
					logger.Error("alert_expiry_tick_failed", slog.String("error", dbcheck.LogError(err)))
				}
				for _, scanner := range productAlertConditions {
					if err := scanner.RunOnce(ctx); err != nil {
						logger.Error("product_alert_condition_tick_failed", slog.String("error", dbcheck.LogError(err)))
					}
				}
				if err := backupRestoreNotifier.RunOnce(ctx); err != nil {
					logger.Error("backup_restore_alert_tick_failed", slog.String("error", dbcheck.LogError(err)))
				}
				cancel()
			}
		}
	}()
	// Short failovers can end between the shared one-minute condition scans.
	// Keep IPsec observation separate; the existing outbox controls delivery cooldown.
	ipsecAlertConditions := alerts.NewScopedProductConditionScanner(alerts.NewIPsecProductHealthSource(pool, ipsecStore), alertPublisher, alerts.IPsecKeys())
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-t.C:
				if !mayTick() {
					continue
				}
				ctx, cancel := context.WithTimeout(electorCtx, 10*time.Second)
				if err := ipsecAlertConditions.RunOnce(ctx); err != nil {
					logger.Error("ipsec_alert_condition_tick_failed", slog.String("error", dbcheck.LogError(err)))
				}
				cancel()
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-ticker.C:
				if mayTick() {
					ctx, cancel := context.WithTimeout(pollCtx, 5*time.Second)
					if e := beamSvc.Sweep(ctx); e != nil {
						logger.Error("beam_sweep_failed", "error", dbcheck.LogError(e))
					}
					cancel()
				}
			}
		}
	}()
	// One elected worker refreshes fixed deployment endpoints. Serving decisions
	// read shared versioned evidence and independently cap every lease at expiry.
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-pollCtx.Done():
				return
			case <-ticker.C:
				if mayTick() {
					ctx, cancel := context.WithTimeout(pollCtx, 10*time.Second)
					if beamSvc.RefreshDomainReadiness(ctx) != nil {
						logger.Warn("beam_readiness_refresh_incomplete")
					}
					cancel()
				}
			}
		}
	}()
	apphttp.StartIdpSyncPoller(pollCtx, idpSyncPort, logger, mayTick)
	// S7.5.4 temporary-grant expiry sweep (enterprise only; no-op in the open build):
	// a lapsed temporary grant's /32 is pushed off every org gateway promptly. Shares
	// pollCtx (cancelled on shutdown).
	apphttp.StartPolicyGrantSweeper(pollCtx, pool, pushHub, mayTick)
	apphttp.StartPolicyMCPGraceTicker(pollCtx, pool, pushHub, mayTick)
	// AI-SEC-2: the moment a runtime first reports it can use the gateway MCP path, its direct route to
	// the MCP server must close. That is a policy change, so the organization is recompiled and pushed.
	mcpDirectPathPolicy := policy.NewService(pool)
	if pushHub != nil {
		mcpDirectPathPolicy.SetNotifier(pushHub)
	}
	aiRuntime.SetMCPGatewayCapableHook(func(ctx context.Context, orgID, _ uuid.UUID) {
		mcpDirectPathPolicy.RecompileOrg(ctx, orgID)
	})
	// F10 JIT approvals own their request-bound rule expiry. The generic policy
	// sweeper intentionally excludes those rows; the elected writer advances the
	// workflow, audit and gateway push atomically here.
	apphttp.StartAgentAccessSweeper(pollCtx, pool, deviceSvc, mayTick)
	// S7.5.3 device-health staleness sweep (enterprise only): a stale report is
	// ABSENCE, and absence never blocks — clears health_blocked past the TTL and
	// pushes the affected orgs. Shares pollCtx (cancelled on shutdown).
	if apphttp.NewDeviceHealthEdition() {
		go deviceSvc.StartHealthSweeper(pollCtx, mayTick)
	} else {
		// DOWNGRADE-RELEASE ([1]): device-health is OFF in this build, so no report
		// will arrive and the sweeper never runs — a device left health_blocked by a
		// prior ENTERPRISE deployment would be excluded from every gateway FOREVER
		// (silent permanent network loss). Disabling a feature must RELEASE its
		// enforcement (the downgrade mirror of unlock-then-opt-in). Best-effort at
		// boot; the interval reconcile still converges if the push is missed.
		if n, err := deviceSvc.ReleaseAllHealthBlocks(context.Background()); err != nil {
			logger.Warn("health_downgrade_release_failed", slog.String("error", dbcheck.LogError(err)))
		} else if n > 0 {
			logger.Info("health_downgrade_release", slog.Int("released", n))
		}
	}

	agentTLS, err := agentCh.TLSConfig("tunnex-control")
	if err != nil {
		logger.Error("agent_channel_tls_failed", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	agentSrv := &http.Server{
		Addr:              cfg.AgentAddr,
		Handler:           agentCh.Handler(),
		TLSConfig:         agentTLS,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		logger.Info("agent_channel_starting", slog.String("addr", cfg.AgentAddr))
		if err := agentSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("agent_channel_failed", slog.String("error", dbcheck.LogError(err)))
		}
	}()

	// App authority is deliberately separate from browser and gateway identity.
	var appProxySrv *http.Server
	if cfg.AppProxyAuthorityAddr != "" {
		leaf, err := agentCA.ServerTLSCertificate("tunnex-app-authority")
		if err != nil {
			logger.Error("app_proxy_authority_tls_failed")
			os.Exit(1)
		}
		listener, err := net.Listen("tcp", cfg.AppProxyAuthorityAddr)
		if err != nil {
			logger.Error("app_proxy_authority_bind_failed", slog.String("error", dbcheck.LogError(err)))
			os.Exit(1)
		}
		appProxySrv = &http.Server{Handler: apphttp.NewBeamProxyAuthorityHandler(beamSvc, appAccessSvc, apphttp.NewAppProxyAuthorityHandler(appAccessSvc, func() bool { return licenceMgr.Has(licence.FeatAppAccess, time.Now()) })), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{leaf}, NextProtos: []string{"http/1.1"}}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32768}
		go func() {
			if err := appProxySrv.ServeTLS(netutil.LimitListener(listener, 256), "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("app_proxy_authority_failed", slog.String("error", dbcheck.LogError(err)))
			}
		}()
	}

	// S11 D3.1-D3.3: the metrics + readiness listener, on its OWN port (never the public router) and
	// bound to loopback unless explicitly configured otherwise — so operational fleet data cannot become
	// internet-reachable by a default nobody revisited. FleetHealthCounts reads the SAME PolicyHealthForNodes
	// the dashboard reads, so the metric and the console can never disagree about what a kind means.
	metricsCtx, stopMetrics := context.WithCancel(context.Background())
	defer stopMetrics()
	if os.Getenv("TUNNEX_DB_POOL_DIAGNOSTICS") == "true" {
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-metricsCtx.Done():
					return
				case <-ticker.C:
					stats := pool.Stat()
					logger.Info("db_pool_diagnostic", "max", stats.MaxConns(), "acquired", stats.AcquiredConns(), "idle", stats.IdleConns(), "acquires", stats.AcquireCount(), "wait_seconds", stats.EmptyAcquireWaitTime().Seconds(), "canceled", stats.CanceledAcquireCount())
				}
			}
		}()
	}
	go func() {
		reg := metrics.NewRegistry(func() map[nodes.PolicyDegradedKind]int {
			// Bound the scrape's DB work: a slow fleet walk must never hold the scraper open.
			ctx, cancel := context.WithTimeout(metricsCtx, 10*time.Second)
			defer cancel()
			return nodeSvc.FleetHealthCounts(ctx)
		}, elector.IsLeader)
		metrics.RegisterPool(reg, pool)
		// BKP-UX-3 D13: no series where there is no host bridge.
		metrics.RegisterBackup(reg, hostUpgradeSvc.BackupIndex, func() (bool, bool, bool) {
			ctx, cancel := context.WithTimeout(metricsCtx, 5*time.Second)
			defer cancel()
			schedule, err := backupschedule.Read(ctx, systemQueries)
			if err != nil {
				return false, false, false
			}
			restoreTest, err := backupschedule.ReadRestoreTest(ctx, systemQueries)
			if err != nil {
				return false, false, false
			}
			return schedule.Schedule != backupschedule.Off, restoreTest != backupschedule.RestoreTestOff, true
		})
		reg.MustRegister(appEvents)
		// readiness = the DB answers. A CP that cannot reach postgres serves nothing useful, and naming the
		// reason beats a bare 503 (diagnosis-from-logs at the readiness tier).
		ready := func() error { return pool.Ping(metricsCtx) }
		if err := metrics.Serve(metricsCtx, cfg.MetricsAddr, reg, ready, logger, elector.IsLeader); err != nil {
			logger.Error("metrics_listener_failed", slog.String("error", dbcheck.LogError(err)))
		}
	}()

	serverErr := make(chan error, 1)
	go func() {
		logger.Info("api_starting",
			slog.String("addr", cfg.Addr),
			slog.String("env", cfg.Env),
		)
		var err error
		if cfg.APITLSCertificateFile != "" {
			err = srv.ListenAndServeTLS(cfg.APITLSCertificateFile, cfg.APITLSPrivateKeyFile)
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-serverErr:
		logger.Error("api_failed", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	case sig := <-stop:
		logger.Info("api_shutting_down", slog.String("signal", sig.String()))
	}

	terminalSvc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = agentSrv.Shutdown(ctx)
	if appProxySrv != nil {
		_ = appProxySrv.Shutdown(ctx)
	}
	pollCancel()        // stop the idp-sync poller
	stopFQDNScheduler() // stop bounded FQDN work before releasing DB leadership/pool
	_ = handoffComposition.Activation.Stop(ctx)
	_ = handoffComposition.Runtime.Stop(ctx)
	stopElector()        // release scheduler leadership (and its connection) before the pool closes
	close(retentionStop) // stop the retention sweep loop
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("api_shutdown_error", slog.String("error", dbcheck.LogError(err)))
		os.Exit(1)
	}
	logger.Info("api_stopped")
}

// ovpnCRLRebuilder adapts the OVPN service to tenancy.CRLRebuilder — a one-method seam so the tenancy
// package does not import the ovpn package (and cannot grow a dependency on its edition-gated surface).
type ovpnCRLRebuilder struct{ svc *ovpn.Service }

func (r ovpnCRLRebuilder) RebuildCRL(ctx context.Context, orgID uuid.UUID) error {
	return r.svc.RebuildCRL(ctx, orgID)
}
