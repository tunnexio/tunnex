# NAME-FIX-1: the account menu shows the person's own name

Status: on `story/name-fix-1`. Local only until the founder says push.

## Problem

Seen on a v0.1.69 control plane: an invitation went to `rajan@gmail.com`; the
person accepted it and typed the name **Shawn**. The audit log shows the actor
as Shawn, but the account menu (sidebar footer button and its popover) shows
avatar "RA" and the name **Rajan**.

## Root cause

The name was saved correctly. `invites.Accept` passes the typed name to
`CreateUser`, which is why the audit log (which reads `users.name`) says Shawn.

The account menu never sees that name:

1. `AuthUser` (the `/auth/me` and login response, `openapi/openapi.yaml`) has
   `id`, `email`, `email_verified` and authority flags, but no `name`. The
   session `Principal` has no name either, so `/auth/me` could not return it.
2. With no name to read, `SidebarFooterProfile` in
   `apps/web/src/components/AppShell.tsx` made one up from the email: the local
   part split on `. _ -` and capitalised ("rajan" becomes "Rajan", initials "RA").

So every user whose name is not their email local part saw the wrong name:
invited users, people who signed up, SSO users (name from the IdP), and the
bootstrap server administrator (stored name "Control Plane Admin", shown as
"Admin").

## Decisions

### D1. `/auth/me` and the login response carry the stored name

`AuthUser` gains an optional `name` (`users.name`, as stored). The session and
CLI-credential resolvers already read the user row on every request; they now
copy `name` onto the `Principal`, and both `AuthUser` builders (`authUser()` for
login and MFA verify, `CurrentUser` for `/auth/me`) set it. No extra query.

Optional, not required, so an older console that does not know the field is
unaffected and a newer console against an older server falls back (D3).

### D2. One rule for the label and initials, in one place

`apps/web/src/lib/accountIdentity.ts` holds `accountDisplayName` and
`accountInitials`. The account menu uses them for the button, the popover and
the collapsed avatar. Initials keep the existing rule, applied to the name:
first letter of the first two words, or the first two letters of a single word
("Shawn" gives "SH", "Shawn Mendes" gives "SM").

### D3. The email-derived label is a fallback only

The old label is used only when there is no usable name: the field is absent
(older server), blank or whitespace (the accept API allows an empty name), or
equal to the email. The last case is real: Okta directory import creates users
with `name = email` (`idpsync/okta_import.go`), and showing a full address
where a name belongs would be worse than the old label.

### D4. Nothing else changes

- Member lists (Users & Groups, group members, audit actor filter, access
  pickers) already show `name || email`; they were right and are not touched.
- Places that say "Signed in as" / "Sign in as" show the email on purpose (it
  is the account identifier) and stay as they are.
- There is no "change my name" screen today; adding one is out of scope.
- No migration or backfill: the stored names are correct; only the display
  was wrong.
