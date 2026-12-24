# PWD-POL-1: a password policy the server administrator sets, and hints people see before they submit

Status: on `story/pwd-pol-1`. Local only until the founder says push.

## Why

The founder asked on 2026-12-23: can an administrator set a password policy, and
does someone setting a password for the first time get an error and a hint when
it does not match? Today:

| # | What is there | What is wrong |
|---|---|---|
| 1 | One rule: 12 or more, checked on the server at signup, invite accept, reset and change. | Nobody can change it. Every deployment has the same rule. |
| 2 | The four password forms carry `minLength={12}` and nothing else. | No form says what the rule is. The browser's own tooltip, or the server's error after submit, is the first a person learns of it. |
| 3 | `len(pw)` counts bytes. | A password in Hindi or with emoji passes with fewer than 12 characters. |
| 4 | No upper limit. | Any length is hashed. |
| 5 | Nothing refuses `password1234`, `123456789012`, `qwertyuiopas` or the person's own email. | These pass the length rule and are the first guesses of any attacker. |
| 6 | Each of the five call sites repeats `len(pw) < password.MinPasswordLen`. | A sixth site would add its own copy or forget it. |

## Decisions

### D1. The policy is deployment-wide and only a server administrator sets it

Passwords belong to users, and one user can be in several organizations.
Signup and invite accept happen before there is an organization to read a
setting from. So the policy is not an organization setting: it sits next to
"Email delivery" in Settings, in a new section "Password policy", and only a
verified server administrator (`requireCPAdmin`) can read or change it.

Storage follows `server_email_settings` (migration 0164): a singleton row
`password_policy` with a `revision` that every save must name (compare and set).
No row means the defaults. The row is not secret, so it is not encrypted.

Every save writes an audit row `server.password_policy_updated` with the old
and new values.

*Rejected:* an organization Owner/Admin setting. This is what was first offered
to the founder in chat; it cannot work for the reason above.

### D2. What the policy contains

| Setting | Default | Range | Configurable |
|---|---|---|---|
| Minimum length | 12 | 12 to 64 | yes |
| Maximum length | 128 | fixed | no |
| Letters and numbers both required | off | on / off | yes |
| Refuse common and easy-to-guess passwords | on | always | no |
| Refuse passwords that contain the person's email name or name | on | always | no |

Length counts characters (Unicode code points), not bytes.

The minimum cannot go below 12: the product has used 12 since the start and
lowering it is never a fix.

"Letters and numbers" is off by default and exists because some audits ask for
it (PCI DSS 4.0 requirement 8.3.6 asks for numeric and alphabetic characters).

*Rejected:*
- Uppercase / symbol rules. NIST SP 800-63B (5.1.1.2) says not to impose
  composition rules; they produce `Password@123`, not stronger passwords.
- Password expiry ("change every 90 days"). NIST says not to force periodic
  changes; people add 1 to the old password.
- Making the common-password and email/name checks optional. They cost a
  legitimate user nothing.

### D3. Common and easy-to-guess passwords

Refused, compared without case and after removing spaces:

- a built-in list of common passwords (written into the binary, no network);
- one character repeated (`aaaaaaaaaaaa`), or a short unit repeated
  (`abcabcabcabc`, `passwordpassword`);
- a run of the keyboard or the alphabet or digits (`qwertyuiop[]`,
  `123456789012`, `abcdefghijkl`, `1q2w3e4r5t6y`);
- a common word followed or preceded by only digits and symbols
  (`password1234!`, `tunnex123456`, `welcome@2026`).

The list is short on purpose. A large breached-password list (hundreds of
thousands of entries, for example Have I Been Pwned) is **deferred to PWD-POL-2**:
it needs a download and a licence check, which the founder approves, and an
offline copy for air-gapped deployments. Trigger: a customer or an audit asks
for breached-password screening.

### D4. The person's email and name

Refused when the password, without case, contains the part of the email before
`@`, or any word of the person's name, of four or more characters. Where a flow
has no email or name yet (none today), that check is skipped.

### D5. One validator, every place a password is set

`password.Validate(pw, policy, password.Context{Email, Name})` returns the list of
failed rules. Every place a person sets a password calls it:

- signup (`auth.Signup`);
- password reset (`auth.ResetPassword`);
- password change, including the forced first change (`auth.ChangePasswordWithAuthority`);
- invite accept that creates an account with a password (`invites`); the
  passwordless accept (SSO) stays as it is;
- the sandbox fixture setup tool (it checks length only; it uses the defaults).

A test fails if `len(...) < password.MinPasswordLen` appears outside the package.

Not validated: the generated bootstrap password and the development seed
passwords. The bootstrap password is a one-time credential (32 random
characters) that must be replaced at the first sign-in, and that replacement
goes through the policy. It does not have to meet the policy itself; no policy
can be saved before the first account exists anyway.

The forced first change reads the rules the same way as every other form: the
"change your password first" wall sits in the organization and verified-user
checks, and the public rules endpoint goes through neither.

### D6. A refused password never uses up a single-use link

A reset link and an invitation can be used once. A refused password must leave
them usable, so the person can try again. Reset validates before the
transaction where it can and otherwise inside it, where an error rolls the
consumption back. Invite accept validates inside its transaction, before
`CreateUser`, with the same rollback. Tests prove both: refuse, then succeed
with the same link.

### D7. The error

`400 weak_password`, as today, so existing clients keep working. The message
names what to fix, in plain words, for example "Use at least 14 characters." or
"This password is too common. Choose a less predictable one." Each failed rule
is also in `details` (`field: "password"`), so a client can show all of them.

Known gap, accepted: the API schema still declares `minLength: 12` on the
password fields. A client that skips the form and sends fewer than 12
characters gets `validation_failed` from the schema check instead of
`weak_password`. Every console form sets the minimum on the field, so a person
using the console does not see it.

### D8. The rules are public, so forms can show them before submit

`GET /api/v1/auth/password-policy` needs no session. It returns the minimum and
maximum length and whether letters and numbers are required. Nothing else:
the common-password list is not served.

The forms read it once and show the rules under the password field, with a mark
that turns green as each length/letters-and-numbers rule is met while typing.
Under it: "Avoid common passwords and your name or email." The server stays the
judge; when it refuses, its message is shown.

If the policy cannot be read, the form shows the defaults and the server still
decides.

Surfaces (all of them): Signup, Reset password, Accept invitation (only when it
asks for a password), Change password (the forced first change and a voluntary
one, which use the same page).

### D9. Existing passwords

A new policy applies the next time each person sets a password. Nobody is
signed out and nobody is asked to change at sign-in.

*Deferred to PWD-POL-2:* "ask everyone to change at next sign-in". A bulk change
could lock out the only server administrator, and people who sign in through
SSO have no password to change. Trigger: a customer asks for it.

### D10. The settings screen

Settings, "Password policy" (server administrators only):

- Minimum length (number, 12 to 64);
- "Require letters and numbers" (switch);
- a read-only line: "Always on: common and easy-to-guess passwords are refused,
  and so are passwords that contain the person's email name or name.
  At most 128 characters.";
- Save. A save with an old revision says the policy was changed by someone
  else and shows the current values.

The section says: "Applies the next time someone sets a password. Existing
passwords keep working. People who sign in through SSO are not affected."

### D11. Release

Building this decides nothing about shipping. It touches signup, invitation and
reset, the first screens of new users, and shipping it needs a release tag. The
founder decides whether it goes into a release before or after 25 December.

Decided 2026-12-23 (founder, "do recommended"): **after the 25 December launch**,
in the first release after it, and only after the real-stack walk in "Proof".
The branch stays local until then.

Changed the same day (founder): **release before the launch.** Shipped in
v0.1.69 (PR #179), website docs in tunnex-web #171. The demo control plane was
upgraded with the console one-click upgrade and walked on 2026-12-24 (see
"Proof").

### D12. Website docs

The tunnex-web docs (security / user management) get a short "Password policy"
section in a separate PR once this merges.

## Proof

- Unit: `internal/password` (every rule, characters not bytes, the error shape,
  and a guard that no call site compares a length with `MinPasswordLen`).
- Database: `internal/passwordpolicy` (defaults, compare and set, range, audit);
  `internal/auth` (signup and change follow a saved policy; a refused reset
  keeps the link); `internal/invites` (a refused accept keeps the invitation).
- API: handler tests (server administrator only, public rules carry only the
  lengths and the switch, read errors redacted); the sessionless and route
  matrix guards.
- Console: rules shown and marked on signup, reset, invitation and both kinds of
  password change; the settings card (save, range, revision conflict,
  read-only).

Walked locally on 2026-12-23 (API, PostgreSQL, Redis and console from this
branch): `walk-artifacts/pwd-pol-1/local-walk-2026-12-23.md`. The forced first
change of a new installation, refusals, and a refused reset and a refused
invitation each then accepted with the same link were all shown there.

Walked installed on 2026-12-24 on cp.tunnex.app:
`walk-artifacts/pwd-pol-1/demo-walk-2026-12-24.md`. Upgrade v0.1.68 to v0.1.69
with the console one-click upgrade; migration 0266 on the existing database
(schema 265 to 266, not dirty); public rules endpoint; the administrator saved
16 with letters and numbers, the audit row recorded it and the hints on change
password, reset and invitation pages followed it; restored to the defaults.

Not walked on an installed deployment: the server refusing a weak password
(needs a real submit on the public demo; shown in the local walk) and signup
(closed after first run; covered by tests). Known cosmetic gap: after saving
the default values the card says "Using the policy saved here" instead of
"Using the defaults".
