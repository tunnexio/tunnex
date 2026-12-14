# Upgrading Tunnex

## The contract

**Upgrades are forward-only. There is no downgrade.** If an upgrade goes wrong, the rollback is
**restore from backup** — which requires the master key you custody separately from the database dump (see
[backup-restore.md](backup-restore.md)). Those two sentences belong together: "forward-only" is only a
reasonable policy because restore-from-backup is a real one, and restore-from-backup is only real if you have
both artifacts.

Why not support downgrade: every schema migration would need a tested reverse path and every artifact version
a backward transform, forever — an enormous ongoing tax for a case that, in practice, operators resolve by
restoring a backup. Forward-only is honest about that rather than shipping a downgrade path nobody exercises.

**Agent version support: N and N-1.** A control plane at protocol version *N* works with gateway agents at
*N* and *N-1*. That is what makes a rolling upgrade possible — you do not have to upgrade every gateway before
the control plane.

This is a mechanism, not a promise. Policy artifacts are stamped with the **oldest** protocol version whose
shape covers their content, so an organization using no new-version features keeps receiving an old-version
artifact its older agents apply correctly. A test (`TestNMinusOneAgentsCanStillApply`) fails the build if that
ever stops being true, and `preflight` tells you before a roll whether any gateway is below the window.

**An agent below the window fails closed, not open.** It refuses the artifact entirely rather than partially
rendering it — so it keeps enforcing the policy it last applied and stops receiving updates until upgraded.
Safe, but you will want to know: that is what preflight is for.

## Before you upgrade: preflight

## Verified host upgrade (online or air-gapped)

When upgrading to a release that introduces **Settings → AI Gateway transport**,
HTTP AI access starts disabled. The former `TUNNEX_AI_ALLOW_PRIVATE_HTTP` flag
does not override the new database policy. HTTPS continues to work; a server
administrator may enable HTTP, including public HTTP, in that screen after
reviewing its unencrypted-transport warning. Subsequent upgrades preserve the
saved choice. See [AI Gateway upgrade guidance](AI-gateway-setup.md#preserve-state-during-upgrades)
for bundled-engine installation and backup requirements.

A single-host Docker deployment installed through `get.tunnex.io` includes a
fixed-purpose local runner. A verified deployment administrator can approve the
exact signed release shown on the dashboard and follow backup, preflight, restart,
and health-check stages there. The browser and API never receive Docker or root
authority: the API writes one bounded request file and the root-owned local runner
invokes the same `upgrade.sh` helper described below.

Older installations without the runner retain the copy-command fallback. Running
the current public installer again repairs managed upgrade assets without applying
an upgrade or replacing deployment secrets. The helper also remains the explicit
path for recovery and air-gapped operation. It refuses to pull or restart anything
until a signed descriptor is verified and the backup/preflight gates pass. The
default is a dry run; `--apply` is an explicit approval.

```sh
./upgrade.sh
./upgrade.sh --apply
```

The installer keeps the operator-facing `upgrade.sh` next to `tunnex.yml` and
installs the fixed-purpose runner plus its privileged helper under the root-owned
`/usr/local/lib/tunnex` directory. It registers systemd path/service units, records the trusted release key and a
baseline hash for that deployment file in `.env`, and the API image carries the
verifier binary. Installation fails if any managed upgrade asset cannot be installed.
The helper refuses an edited `tunnex.yml` before it reaches Docker.
Every successful-main installer fetches the immutable signed `release.json`
descriptor for its exact source SHA and mounts it into the API. Online deployments
then fetch only the signed `tunnex-updates` discovery descriptor when the host
helper runs; a missing, altered, or mismatched descriptor is a hard failure, never
an invitation to pull an unverified tag. Set `TUNNEX_RELEASE_UPDATE_CHECK=false`
and supply `--manifest` for air-gapped operation.

The installer baseline currently covers the deployment compose file only. Image
digest and arbitrary source-tree attestation are intentionally not inferred from a
mutable local Compose tag: the release manifest needs an explicit installed-image
mapping (and a defined source-build policy) before the updater can fail closed on
those cases without rejecting legitimate custom or air-gapped deployments.

For an air-gapped host, place pre-pulled image archives in a bundle directory and
pass `--manifest FILE --airgap BUNDLE`; the helper loads those archives only after
descriptor verification. **The current air-gap path is not yet fully offline:**
the upgrade still runs `docker compose pull`, which contacts the image registry,
and the digests of loaded archives are not checked before `docker load` (a
classic Docker image store does not keep registry digests for loaded images).
Releases before the target-helper hand-off below also fetched `tunnex.yml` and
the upgrade helpers from GitHub. A verified, network-free air-gap path is planned
(UPG-2 ruling U7). Keep the backup dump and manifest together for the documented
forward-only restore procedure.

### The upgrade runs the target release's own helper

The installed `upgrade.sh` (and the dashboard runner's copy) is only a small
trampoline. It:

1. verifies the signed release descriptor with the installation's trusted key and
   its approved source SHA and sequence;
2. refuses a release older than the installed one, and a release with the installed
   sequence but a different source. Re-running the installed release (the supported
   forward fix after a failed upgrade) is allowed. The comparison uses the installed,
   signed `release.json`; if that file is missing or does not verify, the upgrade is
   refused. On the command line only, `--accept-installed-unknown` skips this check
   after you have confirmed the installed version yourself; the dashboard cannot;
3. copies the target release's host files (`upgrade.sh`, `upgrade-runner.sh`,
   `tunnex.yml`, the App Access overlay and restore helper, the AI bootstrap files)
   out of the target's API image, pinned by the digest the signed descriptor names,
   with `docker create` and `docker cp`. The image is never started;
4. runs the target release's `upgrade.sh`, which performs every check, the backup
   and the apply under its own rules.

After a failed upgrade whose release is already installed, server administrators can
also re-run it from the dashboard (Upgrade Center, "Run the upgrade again"). The API
offers this only for the same sequence and source SHA, never an older release, and
not after an App Access authority change (AA-EN-1). Both dashboard actions, upgrade
and re-run, need a browser session and re-authentication: the current password, and
an MFA verification within the last five minutes when the account has MFA.

On a host whose App Access proxy owns public 443 and forwards the console (an
installation converted with `tunnex-app-access adopt`), the console is unreachable
while the upgrade runs and after a failed upgrade, so the re-run there is done on the
command line. See "Console reachability during an upgrade" in the
[App Access README](../deploy/app-access/README.md).

Nothing is downloaded from a mutable URL, and no host file is fetched from GitHub.
The installed copies (`<install>/upgrade.sh` always, and
`/usr/local/lib/tunnex/upgrade.sh` and `upgrade-runner.sh` for the dashboard runner)
are replaced only after the target release has completed a healthy upgrade, so a
failed upgrade leaves the previous helper in place and the next attempt hands off
again. See [UPG-2](UPG-2-upgrade-runs-target-release-script.md).

### Release notes: one-time step for hosts on v0.1.45 or older

> **Upgrades now run the new release's own upgrade helper.** From this release on,
> `upgrade.sh` verifies the signed release, refuses older releases, takes the new
> release's files from its signed API image and runs that release's own helper. A
> release that changes how upgrades work no longer needs any manual step.
>
> Installations on v0.1.45 or older still have the old helper. What to do depends
> on the installation:
>
> - **Installed with the dashboard upgrade runner, without App Access:** nothing.
>   Upgrade once from the dashboard; that upgrade installs the new helper.
> - **With App Access, or upgraded only from the command line, or without
>   systemd:** replace the helper once, as below, then upgrade as usual (one click
>   in the dashboard, or `./upgrade.sh --apply`). This replaces the manual step
>   announced for App Access installations in UPG-1.

The one-time replacement verifies the target release with the key and verifier
already installed on the host, and copies the helper out of the verified image
without running it. Run it in the installation directory, with the target
release's version tag (for example `v0.1.46`):

```sh
cd /opt/tunnex                     # your installation directory
VERSION=v0.1.46                    # the release you are upgrading to
KEY=$(sed -n 's/^TUNNEX_RELEASE_PUBLIC_KEY=//p' .env)
curl -fsSL "https://github.com/tunnexio/tunnex/releases/download/$VERSION/release.json" -o target-release.json
docker compose --env-file .env -f tunnex.yml exec -T api sh -c \
  'cat > /tmp/target-release.json && releaseverify -manifest /tmp/target-release.json -public-key "$1" -print-env' \
  sh "$KEY" < target-release.json > target-release.env      # must succeed
IMAGE=$(sed -n 's/^TUNNEX_API_IMAGE=//p' target-release.env)  # ghcr.io/tunnexio/tunnex-api@sha256:...
docker pull "$IMAGE"
CID=$(docker create --pull never --network none "$IMAGE")
docker cp "$CID:/usr/share/tunnex/host/upgrade.sh" upgrade.sh.next
docker rm "$CID"
install -m 0755 upgrade.sh.next upgrade.sh && rm upgrade.sh.next target-release.json target-release.env
# Only where the dashboard upgrade runner is installed:
sudo install -m 0755 -o root -g root upgrade.sh /usr/local/lib/tunnex/upgrade.sh
```

If `releaseverify` fails, stop: the descriptor is not signed by your installation's
key. Do not substitute a script from any other source. The UI action always requires an explicit deployment-administrator
confirmation and cannot select a different target from the server-verified release.

This does not add a phone-home channel. The browser talks only to its own control
plane, and the API and runner communicate through host-local files. Disabling
`TUNNEX_RELEASE_UPDATE_CHECK` keeps online discovery and the UI action unavailable;
no telemetry, customer data, host logs, or upgrade callback is sent to Tunnex.

`preflight` ships **inside the control-plane image** — it needs `DATABASE_URL`, and an operator running it
before a roll should be reading the database the deployment actually uses, not one named on a laptop:

```bash
docker compose --env-file .env -f tunnex.yml exec -T api preflight   # Compose, in the installation directory
kubectl -n NAMESPACE exec deploy/api -- preflight                    # Kubernetes (the chart's Deployment is "api")
```

It **changes nothing** — every check is a read — and it **refuses** rather than warning, because a warning in
a deploy log is a warning nobody reads. It checks:

| check | why it can strand an upgrade |
|---|---|
| database reachable | an upgrade cannot be assessed, let alone performed |
| migration state clean | a *dirty* state means a previous migration failed part-way: the schema is neither old nor new, and rolling onto it turns a recoverable state into an unrecoverable one |
| agent version window | any gateway below N-1 will refuse its artifact after the upgrade and stop receiving policy updates — the remedy (upgrade those agents first) only exists *beforehand*. This check also **refuses when any gateway's certificate has expired**: such a gateway cannot reconnect at all, so its reported version says nothing about what it can apply, and a fleet containing one is not a fleet to roll onto without knowing. Re-enroll it first |
| rollback plan | forward-only means your only rollback is a verified backup **plus** its master key |

A check that cannot be evaluated is reported as **unknown and refuses** — "I could not tell" and "it is fine"
are different answers, and only one of them may proceed.

The rollback check is an explicit acknowledgement, because preflight cannot see your offsite backup:

```bash
# after taking a verified backup: ./upgrade.sh --backup (see backup-restore.md)
docker compose --env-file .env -f tunnex.yml exec -T -e TUNNEX_PREFLIGHT_BACKUP_CONFIRMED=yes api preflight
```

## The rolling procedure

**Never a flag day.** In order:

```bash
# 1. Back up, and VERIFY the backup against the master key you hold.
#    backupctl/preflight run IN the control plane: that is where the master key and the database URL are.
#    The dump goes through the API's own database connection; the manifest is bound to the dump's SHA256.
kubectl -n NAMESPACE exec deploy/api -- preflight --database-dump > pre-upgrade.dump
SHA=$(sha256sum pre-upgrade.dump | cut -d' ' -f1)
kubectl -n NAMESPACE exec deploy/api -- env TUNNEX_BACKUP_DUMP_SHA256="$SHA" backupctl manifest pre-upgrade > pre-upgrade.manifest.json
kubectl -n NAMESPACE exec -i deploy/api -- backupctl verify --dump-sha256 "$SHA" < pre-upgrade.manifest.json   # must pass before you continue
#    (A Compose installation does all of this itself: ./upgrade.sh takes this backup before it changes anything.)

# 2. Preflight.  Refuses if anything would strand the roll.
kubectl -n NAMESPACE exec deploy/api -- env TUNNEX_PREFLIGHT_BACKUP_CONFIRMED=yes preflight

# 3. Migrate the database. Migrations remain request-compatible for one version (enforced by
#    TestMigrationsAreBackwardCompatibleForOneVersion). A new database fence may deliberately
#    stop an OLD destructive scheduler that cannot honor the new policy; see the note below.
migrate up

# 4. Roll the control-plane replicas. Any mix of old and new continues serving requests during
#    the roll. A fenced legacy scheduler fails closed until leadership reaches a new replica.
#    Scheduler leadership moves on its own: the leader releases its lock as it shuts down and a
#    replica picks it up (see the HA note below).
kubectl -n NAMESPACE set image deploy/api api=ghcr.io/tunnexio/tunnex-api:vX.Y.Z
kubectl -n NAMESPACE rollout status deploy/api

# 5. Gateways reconcile supported policy on their own; no re-enrolment is needed.
#    Upgrade binaries one at a time. An old binary does not gain a new collector
#    default or heartbeat field merely by talking to the upgraded control plane.
```

**Running tunnels are not interrupted by any of this.** Agents forward traffic from their applied state and
reconcile against the control plane periodically; a control plane that is restarting, migrating, or briefly
absent does not touch the data plane. An upgrade is a management-plane event.

### Access-event retention across the v0.1.19 boundary

Do not run v0.1.19 and the original v0.1.20 control-plane images concurrently after applying the v0.1.20
retention schema. The v0.1.19 leader has only the former fixed 30-day sweeper; it cannot see a longer
per-organization policy saved by v0.1.20 and can delete rows that policy was meant to preserve. If the exact
target must be v0.1.20, use a brief management-plane maintenance window: stop every v0.1.19 API replica,
apply the migrations, and then start v0.1.20. Running tunnels continue forwarding during that window.

Prefer upgrading directly to a release that contains migration 0130 or later. Migration 0130 installs the
database deletion fence before replicas roll. A v0.1.19 or original v0.1.20 retention scheduler may report
`access_events_delete_not_authorized` while it still holds leadership; this is the intended fail-closed
result, and no access events are deleted by that attempt. Once a new replica becomes scheduler leader, it
prunes through an exact, live retention run under the current organization policy.

If migration 0130 is being applied to an already mixed v0.1.19/original-v0.1.20 fleet after a non-default
retention policy has been saved, quiesce those legacy API replicas (or at least their retention scheduler)
before migrating. A legacy `DELETE` that acquired the `access_events` table lock before migration reached
its fence can finish first. Once migration acquires that lock, later legacy deletes wait for migration to
commit and then fail closed at the new database guard.

### Why step 3 is safe

Migrations must be request-compatible for one version, and that is a **build-enforced rule**, not a
convention: a census of the shipped migrations found two historical exceptions (a dropped column and a renamed
column), so the property was holding by luck. A guard now fails the build on `DROP COLUMN`, `DROP TABLE`,
`RENAME COLUMN`, `ALTER TABLE … RENAME TO`, narrowing `ALTER COLUMN … TYPE`, and `SET NOT NULL` in any new
migration. A destructive background writer that cannot understand a newly configurable safety policy is the
narrow exception: the schema must reject it before mutation, the old process must fail closed, and the release
must identify that expected scheduler error here.

Removing a column therefore takes two releases — **expand, migrate, contract**: drop the last *reader* of the
column in release N, drop the *column* in N+1. If a release ever genuinely must break compatibility, it will
say so here explicitly and require a short maintenance window; the guard exists to force that to be a stated
decision rather than a surprise.

### Control-plane HA during the roll

Request serving runs on **every** replica; only the periodic schedulers (hub failover, CRL rebuild, flow-log
retention) are leader-gated, via a Postgres advisory lock. A follower is fully **ready** — it serves API
traffic and simply does not tick — so a rolling upgrade never removes capacity.

Honest limit, and it is **two different limits** that are easy to merge into one wrong sentence:

- **The leader stops or dies** — clean shutdown, crash, `kill -9`, container removal. Its Postgres connection
  *closes*, so the session ends and the advisory lock frees immediately; another replica acquires within about
  ten seconds. **Verified on a live deployment**, both for a graceful stop and for a SIGKILL. This is the case
  a rolling upgrade actually produces.
- **The leader is network-partitioned while still running.** Its session stays open from Postgres's point of
  view until TCP keepalive expires, so the lock is not released and takeover can take minutes.
  **Not verified — no partition test has been run.**

Nothing ticks during either window — no failover promotion, no CRL refresh — which is safe rather than degraded,
because those are periodic reconcilers and never sit in the request or data path.

## If an upgrade goes wrong

There is no downgrade. The supported fix is forward: correct the reported cause and run the upgrade again.

If you must go back to the data from before the upgrade, restore the pre-upgrade backup. The upgrade took it
before it changed anything; the finished upgrade's Details in the console show the directory and both file
names (`backups/` in the installation directory, named after the upgrade request).

- **App Access installed:** the upgrade prints the exact `app-access-restore.py` command for its pre-upgrade
  backup. It keeps the external restore barrier and runs fresh-authority recovery
  ([UPG-1](UPG-1-one-click-upgrade-with-app-access.md)). `./upgrade.sh --restore` refuses there and prints the
  same command.
- **Otherwise, on Compose:**

```bash
cd /opt/tunnex     # the installation directory
./upgrade.sh --restore backups/NAME.dump --manifest-file backups/NAME.manifest.json           # dry run
./upgrade.sh --restore backups/NAME.dump --manifest-file backups/NAME.manifest.json --apply
```

The dry run verifies the backup against the master key this control plane holds and exits 2 on a mismatch,
before anything is written. With `--apply` the current database is backed up first (so the restore can be
undone), the API is stopped, the dump is restored into a new empty database that then takes the place of the
live one, and the stack is started again. Tables that the upgrade added are therefore not in the way. The API then migrates the restored schema forward to the installed release:
you get the earlier data on the current release, not the earlier release. [backup-restore.md](backup-restore.md)
has every step, the new-server case and Kubernetes.

Your gateways reconnect on their own: they hold their own keys and pin the agent CA, which is in the restored
database. No re-enrolment, no new certificates.
