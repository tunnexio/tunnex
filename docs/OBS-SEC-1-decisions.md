# OBS-SEC-1: audit gaps found in the Observe review

Status: on `story/obs-sec-1`.

## Why

Alerts, Access Events and Audit Log were reviewed on `main` (0dd1ed4b) by using
the pages as an administrator and by reading the code. This change takes the
security findings about the audit log. Alert delivery and the page wording are
separate changes (OBS-ALERT-1, OBS-UX-1).

| # | Where | What is wrong |
|---|---|---|
| 1 | Gateways, gateway control address | `PUT /api/v1/admin/gateway-endpoint` changes the address every gateway of the deployment is told to dial. It accepts an owner or admin of any one organization, and it writes no audit row. An administrator of one tenant can repoint the gateways of all tenants, and nothing records it. |
| 2 | Audit Log | Acts that belong to no organization are written with no organization: granting or revoking deployment administrator, a control plane upgrade request, server email settings, AI transport settings, the Server Access installation switch, application domains. Every audit read is scoped to one organization, so nobody can read these rows. `writeDeploymentAudit` says so in its own comment. |
| 3 | Sign-in | Nothing records a sign-in, a failed sign-in, a sign-out, a password change or a password reset. After a stolen password is used, the audit log shows what the session did but not that, when or from where it signed in. |

## Decisions

### D1. Only a deployment administrator changes the gateway control address, and the change is audited

- `PUT /api/v1/admin/gateway-endpoint` requires a deployment administrator. An
  owner or admin without that capability is refused with 403
  `gateway_endpoint_admin_required`: "Only a deployment administrator can change
  the gateway control address."
- Reading the address is unchanged (owner, admin, deployment administrator): it
  is shown to them on Gateways and is not a secret.
- A change writes a deployment audit row `gateway_endpoint.updated` with the
  previous and the new address, in the same transaction as the setting. Saving
  the same address again writes nothing.
- The read answers `can_update`, true for a deployment administrator only.
  Console: an owner or admin who is not a deployment administrator sees the
  address without the edit control, with "Only a deployment administrator can
  change this." Enrolling a gateway is unchanged for them.

The first account of an installation is a deployment administrator, so a
single-organization installation is unaffected.

### D2. A deployment administrator can read the deployment's audit rows

- New `GET /api/v1/admin/audit-logs`, deployment administrator only. It returns
  the audit rows that carry no organization, with the same filters, order and
  keyset paging as the organization feed.
- No organization's roster holds the actors of this feed, so each entry carries
  `actor_email`. An organization's feed does not carry it.
- Console: on Audit Log a deployment administrator gets a scope choice,
  "This organization" and "Deployment". Other people see no choice. A deployment
  administrator who belongs to no organization sees the deployment feed instead
  of "You are not a member of any organization yet."
- Nothing is copied into an organization's feed: a deployment-wide event in one
  tenant's history would be hidden from the others and misattributed.

The same feed also shows the other rows written with no organization: a
person's CLI credentials (issued, revoked), which span their organizations, and
rows whose organization could not be resolved when they were written (for
example a two-factor change by an account with no membership).

### D3. Sign-in activity is audited

| Action | When | Actor |
|---|---|---|
| `auth.signed_in` | a session is created: password, password and two-factor code, recovery code, single sign-on | the person |
| `auth.sign_in_failed` | wrong password for an existing account, a deactivated account, a wrong two-factor or recovery code | system `sign-in`, target the account |
| `auth.signed_out` | sign-out | the person |
| `auth.password_changed` | the person changes their password | the person |
| `auth.password_reset` | a reset link is used to set a new password | system `sign-in`, target the account |

- Details: the method (`password`, `password_totp`, `password_recovery_code`,
  `sso`), the reason of a failure, and the caller's address as seen through the
  trusted proxy chain. Never the password, the code or the address typed for an
  unknown account.
- Scope: a sign-in belongs to the account, not to one organization. The row is
  written to every organization the account is an active member of, so each
  organization's administrators see their own people. An account with no
  membership gets one row with no organization (D2 feed).
- Failures are bounded: at most one `auth.sign_in_failed` row per account per
  minute; the row says that further failures in that minute are not listed.
  A failed attempt for an address with no account is not recorded: there is no
  account or organization to attribute it to, and the text is chosen by the
  caller.
- A sign-in whose audit row cannot be written is refused (503). Sign-out and the
  failure rows are best effort: they never block signing out or change the
  answer of a failed sign-in.
- A member's own view of the audit log (their own actions) now includes their
  sign-ins, sign-outs and password changes.
- Console: the rows read as words, for example "Signed in · password and
  two-factor code" and "Sign-in failed · wrong password".

## Found and not changed here

- Password sign-in has no attempt limit. The audit row makes guessing visible;
  limiting it is a behaviour change with lock-out trade-offs and gets its own
  change.
- Email verification, connectivity profile changes and refused (403) requests
  stay unaudited.
- Audit rows still carry no request id.

## Verification

Go tests with a real database (`TUNNEX_TEST_DATABASE_URL`) for D1 to D3
(`apps/api/internal/http/obssec1_test.go`, `internal/mfa/signin_audit_test.go`,
`internal/accountaudit`), web tests for the console parts
(`apps/web/test/obssec1audit.test.tsx`, `gatewayswiring.test.tsx`).

Local results on 2026-11-29: the new tests; the full `http`, `auth`, `mfa`,
`tenancy`, `sso` and `db` packages against a migrated database; web full suite
(279 files); web production build; `apps/cli`. In a run of every API package
together, `beam` failed one migration test that passes on its own, and
`sandboxes` failed tests this change does not touch.

### Walk on the test deployment

Branch build `a6fa44ad` (API and web), 2026-11-29, through the public address,
as a throwaway owner (not a deployment administrator) and a throwaway deployment
administrator.

| Decision | Check | Result |
|---|---|---|
| D3 | Owner signs in | 200; `auth.signed_in`, method `password`, in the owner's organization, with the caller's public address (through the real proxy) |
| D3 | Three wrong passwords for the owner | 401 `invalid_credentials` each, as before; one `auth.sign_in_failed` row, actor `sign-in`, reason `wrong_password` |
| D1 | Owner reads the gateway control address | 200, `can_update: false` |
| D1 | Owner changes it | 403 `gateway_endpoint_admin_required`; nothing stored |
| D2 | Owner reads the deployment audit feed | 403 `cp_admin_required` |
| D1 | Deployment administrator changes the address, then saves the same address again | 200 twice; one `gateway_endpoint.updated` row with the previous and the new address |
| D2 | Deployment administrator reads the deployment feed | 200; the gateway row and their own sign-in (no organization then) with `actor_email`; earlier rows nobody could read before (AI transport settings, CLI credentials) are listed |
| D3 | Owner changes their password, signs out | 204; `auth.password_changed` and `auth.signed_out` in the organization |
| D2 | Console, Audit Log as a deployment administrator who is a plain member | "This organization" shows their own activity; "Deployment" shows the feed with its notice and named actors |
| D1 | Console, Enroll gateway as the owner | the address with "Only a deployment administrator can change this.", no Change control, Generate join token available |

Changed after this walk: the scope control no longer stretches across the page.

Not walked: sign-in with a two-factor code, a recovery code or single sign-on,
and the password reset link (no mail on the test deployment); covered by tests.
The walk accounts are deactivated and the walk's address setting is removed.
