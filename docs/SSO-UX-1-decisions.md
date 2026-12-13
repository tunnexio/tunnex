# SSO-UX-1: setting up and using company sign-in and directory sync without the documentation open

Status: on `story/sso-ux-1`.

## Why

On 2026-12-12 Microsoft sign-in and Entra directory sync were set up on the demo
deployment (v0.1.60) against a real Entra tenant, for the tutorial. Both worked.
Getting there was harder than it should be, and the console said things that
were not true. The whole feature was then read for all four providers:
Microsoft Entra, Google Workspace, Okta and a custom OpenID Connect provider.

| # | What an administrator or a user meets | What is wrong |
|---|---|---|
| 1 | Directly after a directory credential is saved the row says DEGRADED and the dialog says "A poll is failing … last successful sync: never". | Nothing failed. No sync has run. After 30 minutes without one it says ESCALATED. |
| 2 | Chrome filled the directory client secret with 40 characters by itself. | The secret fields are password fields, so the browser's password manager offers and fills them. A wrong secret can be saved without the administrator typing it. |
| 3 | The redirect address for Google and Microsoft sign-in is not shown anywhere in the console. | It has to be found in the documentation. Okta and OpenID Connect show theirs with a copy button, but before the first save that one is built from the browser's address, which is not always the address the server uses. |
| 4 | Microsoft sign-in saves without a tenant ID. | Sign-in then fails for every user, and the sign-in page shows them a sentence written for administrators. |
| 5 | A group is mapped by pasting an object ID from Entra. A wrong ID is accepted. Without a name the Tunnex group is named after the ID. | The mistake shows at the next sync as "no longer exist upstream". Nothing lists the directory's groups. |
| 6 | A wrong directory credential is accepted and reads as healthy until a group is mapped and a sync runs. | A sync with no mapped group does not contact the directory. |
| 7 | To disable Google or Microsoft sign-in, or to change the Google domain list, the client secret must be typed again. | Stated in SSO-SEC-1 as found and not changed. |
| 8 | When saving fails, the message appears on the page behind the dialog. | The dialog stays open and shows nothing. |
| 9 | The row of a configured provider says "Enabled · 0s ago" and "Replace config". | It does not say which application or tenant is configured, although the server returns both. |
| 10 | Dialog texts: "this server serves no read for the directory-sync credential", "Mapping onto an existing group is only allowed if that group is empty, 5 manual groups exist", "Directory sync currently supports Microsoft Entra only". | The first is about the server, not about what to do. The second describes an action the form does not have, and counts all manual groups. The third is no longer true. |
| 11 | Entra and Google directory sync add a directory member to a group only when that person is already a member of the organization (matched by email). | The console does not say so. A new administrator sees "1 member" for a directory group of fifty. |
| 12 | Missing or wrong Entra or Google directory fields answer "Could not complete the request." | The server's codes `invalid_microsoft_credentials` and `invalid_google_credentials` have no sentence. Okta has one. |
| 13 | On the sign-in page every refusal by the identity provider ("user is not assigned to this application") reads "Company sign-in was cancelled." Six other failures read "Single sign-on failed." A lapsed licence reads "SSO is not enabled on this deployment." | The provider's `error` is not read. Codes the server sends have no sentence, or are not passed on. |
| 14 | A failure before the provider is reached shows the server's own message to the user. | "Microsoft SSO requires your organization's Entra tenant ID; shared endpoints are not supported". |
| 15 | Status words differ: Enabled, Disabled, OK, DEGRADED, ESCALATED, Test required. Buttons: Configure, Replace config, Manage, Add connection. | Upper-case operations words in a settings page. |
| 16 | "Install a licence key" on a provider that is not in the plan does nothing. | The link is `#licence`; the page uses `?section=licence`. |
| 17 | An administrator of the open edition reads "Google and Microsoft sign-in require an Enterprise plan." | Okta and OpenID Connect are not mentioned. |
| 18 | Nothing says that a person who signs in through the company's provider is not asked for a Tunnex code. | "Password sign-ins must have 2FA" is the only hint. |
| 19 | No dialog names what has to be set at the provider (application permissions and admin consent for Entra, domain-wide delegation scopes for Google) or links to the guide. | The fields are bare. |

## Decisions

### D1. A directory that has not been synced yet says so

A configuration with no successful sync, no sync time and no error has not been
synced. The row reads "Not synced yet" (neutral, not a warning). The dialog reads
"No sync has run yet. Map a group, then choose Sync now." The sentence about
membership being kept while sync is broken, and "last successful sync: never",
are not shown in this state.

The server's three tiers and their alerting are not changed. The console derives
the state from fields it already receives.

### D2. Status words are sentences an administrator reads

| Server | Row | Was |
|---|---|---|
| not synced yet (D1) | Not synced yet | DEGRADED |
| ok, no group mapped (D9) | Ready, no group mapped | OK |
| ok | Synced | OK |
| degraded | Sync failing | DEGRADED |
| escalated | Sync failing for over 30 minutes | ESCALATED |
| degraded or escalated, never synced | Sync failing | DEGRADED / ESCALATED |
| Okta, paused | Paused | OK |

The explanatory texts keep their meaning.

A sync runs the credential check first, also when no group is mapped (D9). A
check that passed with nothing mapped has proved the credential and synced
nothing, so the row reads "Ready, no group mapped" (neutral) and the dialog
reads "Credential accepted. Map a group to start syncing." The console derives
it from a successful last sync and no mapped group for the provider. When the
groups could not be read it says "Synced", as the server does.

A directory that is failing and has never synced has no "last successful sync"
to speak of. Its dialog reads "The directory has not been synced yet. Correct
the credential and save it again.", with the reason above it; the note about
kept membership and the "Last successful sync" line are not shown, and the row
reads "Sync failing" whatever the server's clock says.

A paused Okta directory reads "Directory sync is paused. Resume it to sync." in
the dialog, and "Sync now" is disabled there.

### D3. A secret field accepts only what the person put there

One component, `SecretInput`, is used for every secret in Settings ›
Authentication, Settings › Directory sync and the connection wizard.

It stays a password field (`type="password"`), because nothing a password field
protects is given up: the value cannot be copied, cut or dragged out, a screen
reader does not read it, the operating system's secure input and the keyboard's
no-learning rule apply, and the masking does not depend on a stylesheet.

What it refuses is a value nobody typed. A change is accepted only when the
browser itself has just announced, on that field, that the person is putting
something in: its `beforeinput` event for typing, composition, paste, drop, undo
or deletion, a paste, a drop, or a composition from start to end. Each counts
only when the event is the browser's own (`isTrusted`), not one a script or an
extension dispatched; key events do not count at all, because Chrome's autofill
and extensions send them before they fill.

- One such event allows exactly the next change. It is dropped when the key
  comes up and expires within a moment, so a key that changes nothing allows
  nothing later.
- A `beforeinput` that announces a replacement (`insertReplacementText`, which
  is how Firefox fills) or names no kind of input allows nothing.
- A change that arrives without one was made by a browser or an extension. The
  field is cleared, also of anything typed before, and the form is never given
  the filled value. Removing characters is always accepted.
- A value written into the field with no event at all is removed when the field
  is focused and when it is left, so the field never shows dots over a value
  the form does not hold.
- The field is an ordinary editable password field to a screen reader. It is
  not made read-only until focus: a fill before focus is refused by the rule
  above.
- Where the secret is required the console checks it itself before the request
  ("Enter the client secret."), and does not rely on the browser's own check.
- Its name ends in a value made when the field is mounted, so the browser's form
  history has no name to remember it by.
- `autocomplete="new-password"`, no spell check, no capitalisation or
  correction, and the attributes the common password managers read as "not a
  login field".

A value the form sets itself, such as emptying the field after a save, is not
judged. The value is never shown; there is no reveal button.

Private keys and service-account JSON stay text areas with `autocomplete="off"`.

Other secret fields of the console (AI providers, email delivery, recording
storage, IPsec) are not changed here.

### D4. The redirect address is in the dialog

The Google and Microsoft dialogs show "Redirect URI" with the address and a Copy
button, above the fields: `<public address>/api/v1/auth/sso/<provider>/callback`.
The public address is the one the server uses (`public_base_url` of
`GET /api/v1/meta`), not the browser's.

The connection wizard uses the same public address before the first save, where
it used the browser's address.

### D5. Microsoft sign-in needs its tenant when it is saved

The tenant field is required in the dialog. The server refuses a Microsoft
configuration with no tenant, or with `common`, `organizations` or `consumers`,
with `sso_tenant_required` (400) when it is saved. It refused those at sign-in
only. Client ID and tenant are trimmed.

The rule belongs to a configuration that is saved as enabled. A Microsoft
configuration saved with `enabled: false` and no tenant is accepted, so that a
configuration stored before this change can still be turned off. In the dialog
the tenant field is required only while "Enabled" is ticked. A shared endpoint
that is typed in (`common`, `organizations`, `consumers`) is refused whether
the configuration is enabled or not; it is never stored by a save.

Configurations saved earlier without a tenant are not changed; they are refused
at sign-in as before, now with a sentence for the user (D11).

### D6. The secret is typed only to set or replace it

For a provider that is already configured, `client_secret` may be left out of
the save. The stored secret is kept. The dialog's field is then optional and
reads "Leave empty to keep the stored secret", as the connection wizard does.
Disabling, enabling and changing the Google domain list no longer need the
secret.

A first save without a secret is refused with `sso_secret_required` (400).

The permission is unchanged (`org:update`): whoever may save may already replace
the secret.

### D7. Errors are shown where the administrator is looking

A dialog that fails to save shows the message inside the dialog, above its
buttons. This is in the shared dialog row, so every settings dialog gets it.

Sentences are added for `invalid_microsoft_credentials`,
`invalid_google_credentials`, `sso_tenant_required`, `sso_secret_required`,
`conflict` (directory group already mapped) and the directory check of D9.

### D8. A configured provider says what is configured

The row of a configured sign-in provider shows the client ID, and for Microsoft
the tenant, under its description. The directory row shows its client ID. The
time of the last change stays in the dialog, as "Last changed 2 hours ago".

Buttons: "Configure" when nothing is configured, "Manage" when something is, for
all rows. The dialog's own button is "Save" (was "Configure" / "Replace config").

### D9. A directory credential is checked when it is saved, and on every sync

Each directory provider gets a check that asks the directory for an access token
and reads one page of groups. A sync runs it first, also when no group is mapped.
A failed check is recorded as a failed sync with its reason.

After a credential is saved the console runs "Sync now" itself and shows the
result. A wrong secret or a missing permission is therefore seen in the dialog
in which it was typed.

Reasons are sentences: "Microsoft Entra refused the client ID or secret.", "The
application has no permission to read groups. Grant GroupMember.Read.All and
User.Read.All (Application) and admin consent.", "The service-account JSON could
not be read.", "The directory could not be reached. It is tried again at the
next sync.", and for Google and Okta a sentence for each cause seen in the walk:

- "Google refused the delegation. Authorise the service account's client ID for
  the two read-only scopes, and check the delegated administrator's address."
- "The Admin SDK API is not enabled in the service account's Google Cloud
  project."
- "The delegated user may not read groups. Use a Workspace administrator."
- "Okta refused the client ID or key. Check the client ID, and that this key is
  registered on the application under Public key / Private key."
- "The Okta application has not been granted okta.users.read and
  okta.groups.read. Grant both under Okta API Scopes."
- "The Okta application has no administrator role that can read users and
  groups. Assign it a read-only administrator role."
- "The Okta application requires DPoP, which directory sync does not use. Turn
  off Require Demonstrating Proof of Possession on the application."

What the provider answered is kept in the server log, not shown.

While the check runs the dialog reads "Checking the credential…". Only a failed
credential check keeps the administrator on the credential form, with the client
ID still filled in and the reason as the dialog's state. The server marks it
with `credential_check_failed` in the health answer. Any other failed sync after
a save (a mapped group that no longer exists, a members read that failed) closes
the form, keeps the new credential, and is shown as "Last error: …". If the
check itself could not be started: "The credential was saved, but it could not
be checked. Choose Sync now to check it."

### D10. A group is chosen from the directory

`GET /api/v1/organizations/{orgId}/idp-sync/{provider}/directory-groups?q=`
returns up to 100 groups of the directory as `id` and `name`, filtered by the
start of the name when `q` is given. Permission: `policy:manage`, as mapping.
It uses the permissions the sync already needs (Entra `GroupMember.Read.All`,
Google `admin.directory.group.readonly`, Okta `okta.groups.read`).

The mapping form becomes a search field over that list. Choosing a group fills
the ID and proposes the directory's name as the Tunnex group name. Groups that
are already mapped are marked and cannot be chosen.

"Enter an ID instead" keeps the manual field, for a directory that cannot be
listed. With a manual ID the name is required: a group is no longer named after
an ID by the console. The server's default is unchanged.

The sentence about mapping onto an existing group is removed; the form has no
such action.

Each listing is bounded to 15 seconds, and listings are limited per
organization; beyond the limit the console reads "Too many searches. Wait a
moment and try again."

After a group is mapped the console runs "Sync now" itself ("Syncing the
group…"), so the row does not read "Synced" over a group no sync has touched.
If that request fails the mapping stays: "The group was mapped. Choose Sync now
to sync it." A paused Okta directory is not synced after a mapping.

### D11. The sign-in page says why

The callbacks read the provider's `error`. `access_denied` is what a provider
sends when the person chooses Cancel, and what some send when they refuse the
person. Its sentence covers both: "Company sign-in was cancelled or refused by
your identity provider. Try again, or ask your administrator whether you are
assigned to Tunnex there." The result of a test or a link in Settings reads the
same.

Okta does not send a person who is not assigned to the application back at all.
Seen in the walk: Okta stops on its own error page ("Bad Request … User is not
assigned to the client application", error code `access_denied`) and never
redirects to Tunnex, so no sentence of ours is shown and none can be. Anything else is
`sso_provider_refused`: "Your identity provider refused this sign-in. Ask your
administrator whether you are assigned to Tunnex there."

Sentences are added, and the codes are passed through by both callbacks:

| Code | Sentence |
|---|---|
| `sso_verification_failed` | The answer from your identity provider could not be verified. Try again. If it keeps happening, an administrator has to check the sign-in settings. |
| `idp_email_unverified` (connections too) | Your identity provider has not verified this email address. Verify it there and try again. |
| `sso_not_configured`, `sso_test_stale` | This sign-in was changed or turned off while you were signing in. Start again. |
| `sso_discovery_failed` | The identity provider could not be reached. Try again in a few minutes. |
| `edition_required` at the callback | New people cannot be added to this organization right now. Ask an administrator. |
| `account_deactivated` | This account has been deactivated. Ask an administrator. |

Password sign-in reads "This account has been deactivated." for the same
account. Both are built from one sentence, so company sign-in says nothing
about an account that password sign-in does not.

A failure to start sign-in shows a sentence for the user, chosen by the code;
the server's message is not shown. Codes with no sentence read "Company sign-in
is not available right now. Ask an administrator."

The message is shown above the sign-in buttons, not under the password form.

No answer says whether an account exists where it did not before.

### D12. Each dialog names what the provider needs, and links to the guide

A short list above the fields, and "Setup guide" (opens
`https://tunnex.io/docs/sso-setup/`):

- Microsoft sign-in: a web application for this tenant only; the redirect URI
  above; the secret's Value, not its ID.
- Google sign-in: an OAuth web client; the redirect URI above; list your domain
  below, or only existing members can sign in.
- Entra directory: a separate application; Application permissions
  GroupMember.Read.All and User.Read.All; admin consent.
- Google directory: Admin SDK enabled; a service account with domain-wide
  delegation for `admin.directory.group.readonly` and
  `admin.directory.user.readonly`; an administrator to act as; a key for the
  service account, which a new Google Cloud organization blocks
  (`iam.managed.disableServiceAccountKeyCreation`) until an organization policy
  administrator allows it on the project.
- Okta directory: a separate API Services application; Public key / Private key
  client authentication, DPoP not required; the scopes `okta.users.read` and
  `okta.groups.read`; a read-only administrator role.

The note about the credential reads: "The secret is stored encrypted and is not
shown again. Enter a new one to replace it."

### D13. Entra and Google directory sync say who is added

Under "Synced groups", for Entra and Google: "A directory member is added to the
group when they are a member of this organization, matched by email. Someone who
has not signed in yet is added at the sync after they join." Okta keeps its own
text, which imports people.

### D14. Small things that were wrong

- "Install a licence key" opens Settings › Licence & plan.
- The open edition's row reads "Google, Microsoft, Okta and OpenID Connect
  sign-in require an Enterprise plan."
- The two-factor row adds: "People who sign in through your identity provider
  are not asked for a Tunnex code. Require the second factor there."
- "Directory sync currently supports Microsoft Entra only" is removed from both
  places. An unknown provider reads "This directory is not supported."
- Okta gets its own hint for the group ID.
- The broken line in the "status unknown" text is repaired.
- The comment that un-mapping is not audited is removed; it is.

### D15. Google and Microsoft sign-in can be tested before they are enabled

A saved configuration has "Test sign-in" in its dialog, enabled or not. It sends
the administrator to the provider with the same redirect address as a real
sign-in, verifies the answer exactly as a sign-in does, and returns to Settings ›
Authentication with the result: "The test sign-in worked. Nobody was signed in
and nothing was changed." or the sentence of D11 for what went wrong. No email
address is returned or shown.

The result is shown on the row of the provider that was tested, and in its
dialog, and nowhere else. The button waits for unsaved changes: "Save your
changes before testing." A test that was started in another session reads "The
test was started in another session, or you signed out. Start it again."

The return of a test carries `sso_flow=test`, which is how the console tells it
from the return of linking a Google or Microsoft identity, whose address is
otherwise the same.

A test signs nobody in, changes no session, creates no account and links
nothing. The administrator's browser must be the one that started it, as for
every sign-in.

Enabling does not require a test: deployments that are enabled today stay as
they are. The dialog says "Test it before you enable it." for a configuration
that is not enabled.

### D16. What was configured can be removed

- Google or Microsoft sign-in: "Remove" in the dialog of a configuration that is
  disabled. The administrator types the provider's name. The configuration and
  its stored secret are deleted. The links between people and their provider
  accounts are kept, so that configuring the same tenant again lets the same
  people sign in.
- An Okta or OpenID Connect connection: "Remove connection" on a connection that
  is disabled and that directory sync does not use. The confirmation says how
  many people sign in through it and how many of them have no password; those
  need an invitation or a password reset afterwards. The connection and its
  links are deleted. While directory sync for Okta is bound to the connection
  the button is disabled with the reason "Directory sync uses this connection.
  Remove directory sync for Okta first."; a refusal that still arrives is shown
  in the confirmation.
- Directory sync: "Remove directory sync" when no group is mapped. The stored
  credential and the configuration are deleted. The confirmation says what
  stops: "People already added keep their membership. Someone who is later
  removed or disabled in the directory is no longer removed here." Groups that
  were un-mapped stay as ordinary groups. For Okta the confirmation adds: "The Okta connection stops
  being managed by directory sync: if it is enabled, a person with a verified
  email who is not yet a member can then sign in and become a member."

Each confirmation lists what will happen and asks for the name of what is
removed, as un-mapping a group does.

Each removal is in the audit log. The permissions are those of saving the same
thing. Nothing is removed while it is in use: an enabled sign-in, a connection
that directory sync is bound to, a directory with mapped groups are refused
with a sentence that says what to do first.

### D17. Google directory sync reads every member of a group

The members of a Google group were read one page (200) at a time and only the
first page was used, so in a larger group the people after the first 200 were
not added, and were removed if they had been added by hand before the group was
mapped. All pages are read. A page that fails makes the whole read fail, so
membership is kept (as for every failed read) rather than cut short.

### D18. A failure after the provider's answer returns to the sign-in page

When the session cannot be created after a successful exchange, the browser was
left on the callback address with a JSON answer. It is sent to the sign-in page
with "Company sign-in is not available right now. Ask an administrator."

### D19. The audit log names what changed in a sign-in configuration

`sso.config_updated` ("Sign-in settings changed"), `sso.config_tested`
("Sign-in settings tested"), `sso.config_removed` ("Sign-in settings removed"),
`sso.connection_removed` ("Sign-in connection removed") and
`idp_sync.config_removed` ("Directory sync removed") have titles. "Tenant ID",
"Secret replaced" (Yes or No), "Outcome", "People linked" and "Issuer" are
labelled. The outcome of a test reads as a short phrase ("Worked", "Refused by
the provider", "Answer could not be verified"), not as its code.

Directory sync has titles too: `idp_sync.config_updated` ("Directory sync
credential saved"), `idp_sync.group_mapped` ("Directory group mapped"),
`idp_sync.group_unmapped` ("Directory group un-mapped"),
`idp_sync.activation_changed` ("Directory sync paused or resumed"),
`group.member_synced_added` ("Member added by directory sync") and
`group.member_synced_removed` ("Member removed by directory sync"). Mapping a
group was not recorded at all; it is now, with "Directory group ID", "Tunnex
group" and "New group" (Yes or No). The directory reads "Microsoft Entra",
"Google Workspace" or "Okta" in these rows.

### D20. The dialogs fit, and a confirmation is its own step

Found in the walk at a window 900 pixels high: the actions an administrator
opens a dialog for were below the fold of a body that scrolls, with nothing to
say that it scrolls.

- The buttons are in the dialog's button row, outside the scrolling body. Sign-in:
  "Remove" and "Test sign-in" on the left, "Cancel" and "Save" on the right.
  Directory sync: "Remove directory sync" on the left, "Close" on the right. What
  is said about a button (why it is disabled, "Test it before you enable it.")
  is directly above the row.
- "What the provider needs" is open for a first configuration and collapsed to
  its header once one is saved. The header opens it; "Setup guide" stays in the
  header.
- A confirmation (removing sign-in, removing directory sync, un-mapping a group,
  removing a connection) replaces the body of the dialog or the step of the
  wizard. "Back" returns to the form. Focus moves to the question. The sentences
  and the name to type are unchanged.
- The directory dialog is the wide one, so the Okta credential form and the
  group search fit. The list of groups is a short box that scrolls by itself,
  and "Map group" stays in view.
- The Okta credential form is in the order it is filled: the connection (the
  organization is shown under it as text), the client ID, the private key,
  whether to start, what it means. The sentence about replacing a key is shown
  only when a key is stored.
- A refused credential is also said directly above "Save credential", and takes
  focus there: after a save the top of the dialog is out of view.
- On the last step of a connection the text says what is true: "Company sign-in
  through this connection is on." once it is enabled.
- A result that returns to Settings is shown once, by its owner: the test of a
  connection by the connections panel, a link by the link panel, a test of
  Google or Microsoft on that provider's row. The owner then takes the result's
  parameters out of the address. A failed connection flow does not say whether
  it was a test or a link; the connections panel shows it where a person has
  one, the link panel where they do not.
- A body that still scrolls keeps a strip for the scrollbar, so it is never drawn
  over the fields. The content of every dialog is as wide as before.
- While the credential form is open, "Sync now" and "Replace credential" are
  not shown; the form's own buttons are the actions.
- The group search starts again (no query, no name, first page) whenever a
  credential is saved, a group is mapped or a group is un-mapped. It is not
  shown while the credential is refused: the reason is already the dialog's
  state.
- The note that membership is kept while sync is broken is shown while sync is
  failing, not on a healthy directory.

### D21. With a lapsed licence, sign-in can still be seen, turned off and removed

Found in the review: with a lapsed licence, sign-in settings and connections
could not be removed or disabled, because every administrative call was behind
the gate of saving; directory sync could be removed. A licence may stop
granting. It must never stop an administrator from reducing who can sign in.

What reduces is not licence-gated:

- reading a Google or Microsoft configuration, and listing the connections, so
  the console can show what exists;
- reading how many people sign in through a connection;
- disabling a Google or Microsoft configuration;
- disabling a connection;
- removing a Google or Microsoft configuration, and removing a connection.

What adds stays gated exactly as before: saving or changing a configuration or
a connection, enabling either, a test sign-in, a connection test, and domain
claims.

A disable with a lapsed licence changes nothing else. For Google and Microsoft
the save must carry `enabled: false`, no secret, and the client ID, tenant and
allowed domains that are stored; anything else is refused with
`edition_required`, and what is then written is only the switch. A connection is
disabled through its activation call, which carries nothing but the switch.

The permissions are unchanged (`org:update` to change, `org:view` to read), and
so are the refusals of D16: an enabled configuration or connection is disabled
before it is removed, and a connection that directory sync is bound to is not
removed. A deployment without the capability answers `edition_required` to all
of it, as before. Sign-in itself was never gated and is not.

The console, with a lapsed licence, shows what is configured and offers
"Disable" and "Remove"; it does not offer saving, enabling or testing.

It knows the licence the way the rest of Settings does: `edition` of
`GET /api/v1/meta`, which the server derives from the licence and which is no
longer "enterprise" once the licence has lapsed. It does not infer it from a
refused call.

- One notice above what exists: "Company sign-in is not in this deployment's
  licence. It cannot be added, changed or turned on without a licence. Existing
  sign-ins keep working, and you can still turn them off or remove them.", with
  "Install a licence key".
- A Google or Microsoft configuration is shown as facts (client ID, tenant or
  allowed domains, whether it is on, when it last changed), not as a form: no
  fields, no secret, no "Save", no "Test sign-in". "Disable sign-in" sends the
  stored client ID, tenant and domains with the switch off and no secret.
- A connection is listed with "Manage", which offers "Disable connection" and
  "Remove connection"; there is no "Add connection", no editing, no test and no
  "Enable".
- Disabling is confirmed as its own step, because it cannot be undone: "It cannot
  be turned back on until a licence is installed." Removing keeps the
  confirmation of D16.
- A provider with nothing stored is not shown, and with nothing stored at all
  nothing of this is shown: the open edition's page is unchanged.
- A refusal for want of a licence that still arrives is said where the request
  was made, with nothing to retry: "This needs a licence. Install a licence key,
  then try again."

## Not weakened

- Nothing that was refused is accepted, except a save without a secret for a
  provider that has one (D6), under the same permission.
- No secret, token or provider answer is returned to the browser. D9's reasons
  are fixed sentences.
- D10 reads group names with the stored directory credential, for an
  administrator who may already map any group ID.
- SSO-SEC-1's rules for linking, domains and tenants are untouched.

## Found and not changed here

- Enabling Google or Microsoft sign-in does not require a test; an Okta or
  OpenID Connect connection cannot be enabled without one. Google and Microsoft
  are still configured per provider, one each, and not as connections
  (SSO-SEC-1, founder question 1).
- An unmanaged Okta or OpenID Connect connection adds any verified email as a
  member (SSO-SEC-1 row 6).
- Every organization's enabled connections are on the public sign-in page; the
  Google and Microsoft buttons disappear when two organizations enable the same
  one (SSO-SEC-1 row 7).
- A first sign-in makes a member. Administrators are not told; the audit log has
  `member.jit_joined`.
- The website's guide: Google's steps do not mention the domain list; "Generic
  OIDC does not provision users" and the Microsoft linking sentence do not match
  the product. A change in `tunnex-web`.
- The other secret fields of the console (D3).
- A transient failure of the credential check skips that poll for all groups of
  the directory, so removals wait for the next poll (10 minutes). Nothing is
  removed and nothing becomes "group gone".
- Okta shows its own error page to a person who is not assigned to the
  application and does not send them back, so Tunnex cannot say anything to them
  (D11).
- The test and the link of an Okta or OpenID Connect connection return to
  Settings with the same address, so a failure does not say which of the two it
  was (D20).
- The Google group search matches the start of the name only, sends only the
  leading letters and digits to Google, and lists at most 100. In a large
  directory a group can be missed; "Enter an ID instead" maps it.
- Un-mapping a group removes its members from the group and nothing else. The
  record that a person's access came from that group stays, and nobody's
  membership of the organization is ended. For Entra and Google this changes
  nothing, because they only add people who are members already. For people
  Okta imported it means: un-map their only group and they stay members; and if
  they were in two mapped groups, leaving the second no longer ends their
  membership. Whether un-mapping should end the membership of someone whose
  last source it was is a decision about who loses access, not a repair.
- A test sign-in whose state has expired at the provider returns to the sign-in
  page, and a signed-in administrator is sent on to the dashboard without a
  message.

## Verification

Web: `apps/web/test/ssoux1.test.ts`, `ssoux1.test.tsx`, `ssoux1d15.test.ts`,
`ssoux1d15.test.tsx`, `ssoux1walk.test.tsx`, `ssoux1okta.test.tsx`, `ssoux1d21.test.tsx` and the existing SSO, directory and credential tests. API: `ssoux1_*_test.go` in `internal/idpsync`,
`internal/sso`, `internal/http`, and `internal/session`.

Local results on 2026-12-12:

- Web: type check, production build, full suite (297 files, 4156 tests) with
  Node 24 in an `en_US` locale. Three tests of the data-retention settings,
  which this change does not touch, fail in an `en_IN` locale ("500,000" is
  written "5,00,000").
- API, with a database, open and enterprise builds: `internal/idpsync`,
  `internal/sso`, `internal/session`, `internal/http`; `go vet` and the build
  for Linux. `db` and `db/sqlc` before the review fixes, which changed nothing
  there.
- Generated code: the generators' own commands give no difference (`make
  generate-check` itself needs images that are not on this machine).
- An independent review of the whole change found nothing that blocks and no
  fault in permissions, organization scope, query building or kept membership.
  What it found is in this paper: D3 as it now is, the `access_denied` sentence
  of D11, the check flag of D9, the bound and limit of D10, and the two
  entries on the check and on the Google search under "Found and not changed".

Not run:

- The end-to-end suite. Three of its files follow the new words and the new
  audit payload.
- A password manager, a phone and an IME (see "Not walked").

### Walk on 2026-12-13

By hand in Chrome, on a local stack of this branch with a licence: against a
real Entra tenant, then a real Okta organization and a real Google Workspace.

| Decision | Check | Result |
|---|---|---|
| D4 | The Microsoft dialog shows the redirect URI | shown for the server's public address; the copied address was registered in Entra |
| D7, D5 | Save with empty fields; save with tenant `common` | "Enter the client ID." in the dialog; the tenant sentence in the dialog, nothing saved |
| D3 | Secret typed and pasted; a scripted fill after a made-up key event; a silent fill (preview page) | accepted; refused and the field emptied; emptied when the field loses focus |
| D8 | A saved configuration | the row shows the client ID, the tenant ID, "Disabled" and "Manage" |
| D15 | Test sign-in on the disabled configuration | Microsoft's consent, back to Settings, "The test sign-in worked. Nobody was signed in and nothing was changed." on the Microsoft row only; the session unchanged |
| D6 | Enabled, then disabled, each with the secret field empty | saved both times; the sign-in page lists Microsoft only while it is enabled |
| D9 | A directory credential with a wrong secret, then with the right one | "Microsoft Entra refused the client ID or secret." and "The directory has not been synced yet…", the form kept open, row "Sync failing"; then "Credential accepted. Map a group to start syncing.", row "Ready, no group mapped" |
| D10 | Typing "E" in the group search; choosing the group; Map group | "Engineering" listed from the real directory with its ID; the name filled in; mapped and synced by itself, row "Synced", the group listed as "Already mapped" |
| D16 | Directory sync with a group mapped; un-map and removal; sign-in "Remove" | "Remove directory sync" disabled with its reason; un-map and removal with the name typed, then "Not configured"; "Remove" disabled with its reason while enabled, and the confirmation step for a disabled one |
| D19 | The audit log after the above | the sign-in and directory rows have titles |
| D20 | The configured Microsoft dialog at a window 900 pixels high | fits with no scrolling; the button row and the confirmation step as described; "Back" returns to the form |
| Okta: connection | Save an Okta connection, test it, enable it | saved; the test returned "Sign-in verified. Review the connection below before enabling it."; enabled |
| Okta: D9 | Directory credential with no key registered, without the scopes, without an administrator role, then with the role | refused each time, then accepted |
| Okta: D10 | The group search; mapping "Platform Team" | groups listed and found by the start of the name; mapped; the search started again |
| Okta: sync | Sync now with a mapped group | the Okta user security@tunnex.io imported as a member |
| Okta: D16 | Remove a connection that directory sync is bound to | refused by the server |
| Okta: D11 | Sign in as a person who is not assigned to the application | Okta stops on its own error page ("User is not assigned to the client application", `access_denied`) and does not return to Tunnex |
| Google: D15, D6 | Test sign-in; enable without typing the secret again | the test worked; enabled |
| Google: sign-in | admin@tunnex.app signs in with Google | signed in and became a member on first sign-in |
| Google: D9 | Service-account JSON that is broken; the Admin SDK API off; the Admin SDK API on | "The service-account JSON could not be read."; "Google refused the delegation…", which was the wrong sentence for this cause; accepted |
| Google: D10 | The group search; mapping "Platform Team" as "Google Platform Team"; Sync now | listed and mapped; the member added, count 1 |

Found in the walk and fixed (D20, D19): actions below the fold of both dialogs;
"Sync now" and "Replace credential" shown above an open credential form; the
group search keeping an old refusal after the right credential was saved;
keeping its text and the mapped group after a mapping; still saying "Already
mapped" after an un-map; a confirmation appended under the form with its field
and button out of view; and no audit row for mapping a group.

Found in the Okta and Google walks and fixed: the result of a connection test
shown twice, and its parameters left in the address; the last step of a
connection still saying "Enable it when you're ready" after it was enabled;
removing a connection that directory sync uses refused only after the name was
typed, with a "Retry" that could not help; the Okta credential form not fitting,
in the wrong order, and speaking of replacing a key on a first configuration;
the reason for a refused credential out of view; "Map group" below the fold;
the credential check giving one sentence for several causes (the Admin SDK API
being off read "Google refused the delegation"); and nothing telling an
administrator that a new Google Cloud organization blocks service-account keys.

Walked again after the fixes, same day, in Chrome against the rebuilt local
stack: the Okta and Google "What the provider needs" boxes; "Remove connection"
disabled with its reason while Okta directory sync uses the connection; and the
Admin SDK API turned off in the real Google project. That last one still read
"Google refused the delegation": Google's answer is about 3 KB and only its
first 2 KB was read, so its error codes could not be parsed. The codes are now
read from up to 64 KB of the answer and the server log keeps the first 2 KB.
With that, "Sync now" read "The Admin SDK API is not enabled in the service
account's Google Cloud project.", and succeeded again once the API was back on.

Not walked:

- A real sign-in of a person who is not an administrator.
- A custom OpenID Connect provider.
- The other fixes found in the Okta walk (result shown once, address cleaned,
  enable-step text, a refused credential's reason in view), after they were made.
- The DPoP sentence for Okta.
- D21 in a browser: a deployment whose licence has lapsed.
- A password manager extension, Android, iOS and an IME.
- The end-to-end suite.
