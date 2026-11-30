# SSO-SEC-1: Google and Microsoft sign-in is tied to the provider's own identifier, not to an email

Status: on `story/sso-sec-1`. Local commits only.

## For the founder

Two questions are yours. Neither is decided or built here.

1. **Move Google and Microsoft onto the connections model.** Today there are
   two SSO systems: the per-provider configuration (Google, Microsoft) and
   connections (Okta, custom OIDC). This story makes the first one as strict as
   the second, so there are now two tables of bound identities, two link
   actions and two callbacks that do the same job. Recommendation: yes, as its
   own story after launch. It needs a data move (configurations and the bound
   identities of D1), a redirect URI change that every customer has to make at
   Google or Entra, and a decision on what the "sole organization" button on
   the login page becomes. None of that is safe to do inside a security fix.
2. **Allow a private identity provider issuer.** A custom issuer must be public
   HTTPS on port 443 (`ValidateCustomIssuer`), and every request to it is
   pinned to a checked public address. A private issuer means the API makes
   requests to an address an organization administrator chose inside the
   deployment's network. Recommendation: not as a per-organization setting.
   If it is needed, make it a deployment setting that only a deployment
   administrator can change, with a list of allowed hosts, and keep the public
   rule as the default.

One decision below is stricter than the starting point I was given. It is
marked in D4 and is one condition to relax if you prefer the other trade.

## Why

SSO has two systems. Connections bind a person to (connection, issuer,
subject), ask an existing account to link while signed in, and tie the flow to
the browser. The per-provider flow for Google and Microsoft did none of that.
Read on `main` (265de744).

| # | Where | What is wrong |
|---|---|---|
| 1 | `sso.resolveUserWithAuthority`, `DecideLink` | The person is found by email across the whole deployment. Any verified account with that email is attached and gets a session. The provider's subject is not stored. The account does not have to belong to the organization. |
| 1a | `microsoftNormalizer` | The `email` claim is preferred over the sign-in name and always marked verified. In Entra the tenant administrator sets that attribute to any text. So an organization administrator who may configure SSO (`org:update`) points the configuration at a tenant of their own, sets `email` to the address of a deployment administrator or of another organization's owner, and is signed in as that person. Confirmed with a test before the fix. |
| 2 | `ensureMembership` | Whoever the provider signs in becomes a member of the organization. Google has no domain restriction, so with an "external" OAuth client any Google account joins. An existing account from another organization is joined too. |
| 3 | `StartSsoLogin`, `SsoCallback` | The flow is not tied to the browser that started it. A callback link made in one browser completes in another (login CSRF). |
| 4 | `ssoRejectCodes` | The service refuses with `sso_link_required`. The handler passes only `unverified_local_exists`, `idp_email_unverified` and `edition_required`, two of which the service never returns. The person sees the generic failure text. |
| 5 | Both callbacks | A deactivated account completes the callback and gets a session cookie. Every later request is refused in `session.go`, so the person lands in the console and is thrown out with no reason. Password sign-in refuses at once with `account_deactivated`. |
| 6 | Connections callback | It creates a deployment-wide account for any unused email its provider asserts, and marks it verified. Not changed here, see below. |
| 7 | `GET /api/v1/meta` | Lists the id and name of every enabled connection of every organization without sign-in. Not changed here, see below. |

All seven are as described in the story brief. Two details differ:

- Row 4: the two codes the handler allowed were never returned by the service,
  so no refusal of the old flow reached the login page with its own text.
- Row 2 is wider than "any Google account can join": an account that already
  exists in another organization was joined as well, which is the same door as
  row 1 seen from the membership side.

## Decisions

### D1. A Google or Microsoft identity is bound to the provider's identifier

New table `sso_provider_identities`: (organization, provider, issuer, subject)
points at one account. An account has at most one identity per organization
and provider.

Sign-in looks the subject up first. The email in the token is not used to find
a bound person.

- Issuer is the issuer of the verified token. For Microsoft it contains the
  tenant, so a configuration pointed at another tenant matches no bound
  identity.
- Google subject: `sub`.
- Microsoft subject: `oid` (the directory object id) when the token has it,
  else `sub`. `sub` at Microsoft is different for every application, so a
  replaced client would unbind everyone. `oid` is the same for the whole
  tenant. Neither can be set by the tenant administrator.

### D2. A bound sign-in needs an active account and active membership

The bound account must be active and must hold membership in the organization
that owns the configuration. Otherwise the sign-in is refused and no session is
issued (`account_deactivated`, `sso_membership_required`).

Before, a person who had been removed from the organization still got a
session, with whatever they hold in other organizations. A sign-in no longer
adds an existing account to an organization (row 2).

### D3. A new email is provisioned and bound

No bound identity and no account with that email: the account is created, its
subject is recorded, and it becomes a member, as before. Two gates apply: the
licence gate that was already there, and the Google domain list of D6.

### D4. An existing account is attached automatically only when that is provably safe

No bound identity, and an account with that email exists. It is attached
without asking only when all of these hold:

1. The account existed before this upgrade and had no password then. The
   migration records those accounts once (`sso_legacy_attach_candidates`). A
   fresh install records none, so there this path never runs.
2. It still has no password, no connection identity and no other bound
   identity. So it has no other way to sign in.
3. It is active, its email is verified, and the provider verified the email.
4. It is an active member of this organization.
5. It has no active membership in any other organization.
6. It is not a deployment administrator.

Why this is safe: an account with no password and no other identity has no
credential of its own. Before the upgrade the only ways into it were a
provider sign-in for its email or a password reset by email. If it belongs to
this organization only and is not a deployment administrator, it holds
nothing outside this organization. Attaching it cannot reach another
organization or the deployment. The record of condition 1 is removed when the
account is attached or linked, so it happens once.

Everyone else is refused with `sso_link_required` (or
`sso_membership_required` when they are not a member) and links while signed
in (D5).

Stricter than the starting point: the starting point attached every
single-organization member who is not a deployment administrator. That lets an
organization administrator sign in as the organization's owner when the owner
uses a password, because the administrator controls the SSO configuration.
Condition 2 closes that: an account that has a password is never attached by
an email, it links once. To relax it, remove the password part of condition 2
in `attachable`.

What is left open: until a recorded account signs in once after the upgrade,
an administrator of its own organization who controls the provider can attach
it, and that account may hold a higher role in the same organization. It is
limited to that organization by conditions 5 and 6. Seeded accounts with no
password are recorded too; the same conditions apply to them.

### D5. Linking Google or Microsoft while signed in

There was no link action for the two providers. Added, the same shape as the
connections one:

- `GET /api/v1/organizations/{orgId}/sso-links` lists the enabled providers of
  the organization and whether the caller has linked each. Any member may read
  it. A deployment without SSO answers with an empty list.
- `POST /api/v1/organizations/{orgId}/sso/{provider}/link` starts a link flow
  for the signed-in person. Verified email required.
- The callback completes it only in the same browser, for the same signed-in
  account, when that account is still a member and the provider's email is the
  account's email. It then records the identity and returns to Settings,
  Authentication with the result.

Linking again replaces the person's earlier identity for that provider. That
is how people continue after the tenant is changed.

In the console the two providers appear in "Link company sign-in" next to the
connections.

### D6. Microsoft: the sign-in name, not the `email` attribute

The email of a Microsoft identity is `preferred_username` (the sign-in name).
Entra accepts a sign-in name only in a domain the tenant has proved it owns,
or in its own `onmicrosoft.com` domain. A guest's sign-in name is the address
the guest authenticated with at home. The tenant administrator cannot point
either at another company's mailbox. A token whose sign-in name is not an
address is refused.

The `email` attribute is free text. It is no longer trusted. It is used for
one thing: when no account exists under the sign-in name, an account under the
`email` value is looked for, so that a person whose account was created from
`email` before the upgrade is found and not given a second account. That
account is attached only under D4, or linked under D5. A new account is never
created from `email`.

### D7. Google: allowed email domains

A Google configuration has a list of allowed email domains.

- List not empty: every Google sign-in must have a verified email in one of
  the domains, bound or not. Others get `sso_domain_not_allowed`.
- List empty: only people who are already members sign in. Nobody new is
  added (`sso_membership_required`).

Existing configurations get an empty list. Their members keep signing in.
What stops for them is "anyone with a Google account joins", which is the
defect. The administrator adds the company domains to admit new people again.
A new configuration starts the same way, so "any Google account" is never the
default.

The list is checked against the email Google verified. Microsoft
configurations refuse a list: the pinned tenant is their boundary.

### D8. The flow is tied to the browser

Start sets a cookie with a random value and stores its hash in the flow state,
the same mechanism as connections. The callback completes only with that
cookie. A callback from another browser is refused and does not use up the
flow, so the person who started it can still finish.

The cookie is `tnx_sso_flow` (`__Host-tnx_sso_flow` on HTTPS). It is separate
from the connections cookie so that the two flows do not overwrite each other.

A flow started before the upgrade and finished after it is refused once; the
person starts again.

### D9. Every refusal reaches the login page with what to do

| Code | Text on the login page |
|---|---|
| `sso_link_required` | "An account with this email already exists. Sign in with your password or your existing method, then open Settings, Authentication, Link company sign-in. No password yet? Use Forgot password to set one." |
| `unverified_local_exists` | "An account with this email already exists and its email is not verified yet. Sign in with your password, verify the email, then link company sign-in in Settings." |
| `sso_membership_required` | "This sign-in is for members of the organization. Ask an administrator to invite you. If you already have an account, accept the invitation with it, then link company sign-in in Settings." |
| `sso_domain_not_allowed` | "Your email address is not in a domain this organization allows for Google sign-in. Use your work account, or ask an administrator." |
| `account_deactivated` | "this account has been deactivated" (the sentence password sign-in gives) |
| `idp_email_unverified`, `edition_required`, `invalid_state` | unchanged |

`sso_consent_denied` is passed through too: the callback no longer answers a
cancelled sign-in with a raw error body. Anything else is still shown as the
generic failure, and no error text is ever put in the address.

### D10. A deactivated account is refused at both callbacks

Both callbacks check the account before a session is made. A deactivated or
deleted account is refused with `account_deactivated`, gets no cookie, and the
refusal is recorded in the account's sign-in history like the password one.

## What happens on the first sign-in after the upgrade

| Who | First Google or Microsoft sign-in |
|---|---|
| Signs in only with SSO, member of one organization, not a deployment administrator | Works. The identity is bound on that sign-in. Nothing to do. |
| Has a password as well | Refused once with the link text. Signs in with the password, links in Settings, then SSO works. |
| Signs in only with SSO, and is a deployment administrator or a member of more than one organization | Refused with the link text. Uses Forgot password to set a password (needs outgoing email), signs in, links. |
| Microsoft, the `email` attribute differs from the sign-in name | The existing account is found through the `email` value. Then the first or second row applies. |
| Removed from the organization, or never a member, with an account elsewhere | Refused: ask an administrator for an invitation. |
| No account, Microsoft | Account created and joined, as before. |
| No account, Google | Refused until the administrator lists the domain. Then created and joined. |
| Deactivated | Refused with the deactivated message. |
| After the tenant ID is changed | Everyone bound to the old tenant must link again. |

## Existing tests changed on purpose

| Test | Change |
|---|---|
| `TestDecideLinkMatrix` | Removed with `DecideLink`. The matrix is now `TestSSOSEC1FirstSignInOfAnExistingAccount`. |
| `TestMicrosoftNormalizer` | Asserted that `email` is used and verified. Now asserts the sign-in name is used and `email` is only the hint. |
| `TestSSOFlowHappyPathCreatesUserAndMembership`, `TestSSOFlowStateIsSingleUse`, the other `TestSSOFlow...` | The harness lists `example.com` as an allowed domain and passes the browser binding. |
| `TestSSOAppReturnOwnedIntegration` | Signed in as an existing account by email. The account is now a member recorded for attachment, and the calls pass the binding. Runs only on the owned stack; not run here. |
| `TestSSOCallbackLandingUsesVerifiedFlowPortal` and `portalLandingSSOStub` | The port has one start and one callback method that carry the binding. |
| `TestStartSsoLoginForwards...` stub | Same signature change only. |
| `TestConfigSealAndDecryptAfterRestart`, `TestGetSsoConfigPayloadCarriesNoSecret` | `Set` takes the domain list. |
| `TestAdmissionPathsDoNotDependOnSignup` | Looked for the word `LinkCreate` in `sso/service.go`. It now looks for the `CreateUser` call that branch makes. |
| Owned-stack fixtures (`app_access_sso_browser_fixture`, `app_access_native_sso_browser_fixture`, `server_access_identity_fixture`) | Their member signed in by email. The fixture now binds the member's identity. Run only on the owned stack; not run here. |

## Found and not changed here

- Row 6: connections create a deployment-wide verified account for any unused
  email a custom provider asserts. Closing it needs proof that the
  organization owns the email's domain, which is the domain claim feature and
  not a small change.
- Row 7: `/api/v1/meta` lists every organization's enabled connections. The
  login page builds its buttons from that list, also for the
  `/login?connection=` link people are given. Hiding the list breaks sign-in
  where two organizations use connections. It needs a lookup of one connection
  by id on the login page.
- Connections still add a bound person back to the organization when their
  membership row is gone, and still issue a session to a bound person whose
  membership is revoked (D2 fixes this for Google and Microsoft only).
- A session from any SSO sign-in is for the account, not for the organization
  that owns the provider. An organization that controls its provider can sign
  in as a person bound to it, and that person may also be a member elsewhere.
  Sessions limited to one organization would close it. D4 conditions 5 and 6
  keep it from happening without the person's own link.
- SSO sign-in is not held to the organization's two-factor rule; the provider
  is trusted for it.
- Google: the `hd` claim (managed Workspace account) is not required. A
  personal Google account registered with a company address passes the domain
  list.
- Entra's optional claim `xms_edov` (domain owner verified) is not read.
- Refused SSO sign-ins other than a deactivated account are not recorded in
  the sign-in history, and SSO callbacks have no failure limit.
- The `client_secret` must be typed again on every save of a provider
  configuration, also to change only the domain list.
- Bound identities of a person removed from an organization stay, in both
  systems. D2 makes the Google and Microsoft ones unusable while the person is
  not a member.
- `seed-enterprise` and `dev-sso-config` write a Google configuration with no
  domain list unless `TUNNEX_SSO_ALLOWED_DOMAINS` is given to the second.
  `docs/dev-sso-local-walk.md` is updated for D4.
- The row of a Google configuration with no domains reads "Enabled · members
  only". There is no banner that tells an administrator after the upgrade that
  new people are no longer admitted.

## Verification

Go, real database, Redis flow state and a signing fake identity provider
(`internal/sso/ssosec1_test.go`): the attack of row 1a against ten kinds of
account, by the `email` attribute and by the sign-in name (no account
returned, nothing bound, no membership, no account created); bound sign-in
found by subject and issuer (D1); active account and membership (D2, D10,
with the sign-in history row); the twelve cases of a first sign-in for an
existing account (D4); the Microsoft sign-in name, `oid`, and the old `email`
account (D6); the Google domain list and its validation (D7); the browser
binding, a cancelled sign-in and a disabled provider (D8); linking (D5); the
connections callback for a deactivated account (D10).

Go, the handlers (`internal/http/ssosec1_test.go`): every refusal code in the
login address with no session cookie, for both callbacks (D9, D10); the
binding cookie on start and its reading on callback (D8); the link return to
Settings (D5); the attack through the real start and callback handlers with
the real service, and the deactivated refusal after a real sign-in; a member
with a password linking Google and then signing in; the link endpoints
without SSO.

Row 1a before the fix: the same attack written against `main` (265de744), run
on a copy of `main` with its own database, returned the other organization's
owner and the deployment administrator. The copy and its database are removed.

Web (`test/ssosec1.test.tsx`): the sentence for each code on the login page,
the deactivated sentence equal to the password one, the two providers in "Link
company sign-in", the link outcomes, the domain list field.

Local results on 2026-11-30, against a database of this branch's schema
(`ssosec1_full`, migrated to 261, in the local test Postgres; the shared
`rbac2_full` is at an older schema and was not changed):

| Check | Result |
|---|---|
| `go vet` on `internal/sso`, `internal/http`, `internal/auth`, `db/...`, the two tools; `go vet ./...` | clean |
| `gofmt -l` on the same | nothing listed |
| `go test -count=1 ./internal/sso ./internal/http ./db/...` | `ok` for `internal/sso` (6.3 s), `internal/http` (252.8 s), `db` (134.6 s), `db/sqlc` |
| `internal/auth`, `internal/rbac`, `internal/api`, `internal/accountaudit`, `internal/idpsync`, `internal/invites`, `internal/session`, `internal/seeddata`, `internal/testpostgres`; `apps/cli ./...` | `ok` |
| Web full suite | 287 files passed, 3892 tests passed, 2 expected fail |
| `tsc --noEmit`, `pnpm build` | clean, built |

The first full run of `internal/http` failed one test, the entitlement ledger
count, because the two link endpoints answered `edition_required` without
SSO. They now answer an empty list and `sso_not_configured`, which is also the
truer answer, and the ledger is unchanged.

Not run: the owned-stack integration tests (`TestSSOAppReturnOwnedIntegration`
and the three browser fixtures), the end to end browser tests, and any walk
against a real Google or Entra tenant. D6 rests on Entra's rule for sign-in
names and on `oid` being in the token when the `profile` scope is asked for;
both are from Microsoft's documentation, not from a live tenant. Walk both
providers on the test deployment before release.
