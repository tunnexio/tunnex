# RBAC-2: people-management follow-ups after RBAC-0 and RBAC-1

Status: in progress on `story/rbac-2` (local, not pushed).

## Why

The eight findings of the 2026-11-26 audit were re-checked on `main` (5b93ef81)
before the Users and roles video. All are fixed. Reading the fixes and using the
page as an administrator left three things.

| # | Where | What is wrong |
|---|---|---|
| 1 | Reset two-factor authentication | The factor belongs to the account, not to one organization, but the rules look only at the person's role in the caller's organization. An admin or a Helpdesk person in organization A can clear the factor of someone who is a plain member in A and an owner or admin in organization B. `TestRBAC0MFAResetProtectsCPAdminAndSelf` even asserts that this succeeds. |
| 2 | Invite user | Changing a role asks for the administrator's password and recent two-factor check (RBAC-0 D9). Inviting a new address with an admin-grade role does not. A stolen admin session can therefore create a second administrator it controls without ever knowing the password. |
| 3 | Users & Groups, Roles tab | The tab shows the same member table as Users. Nothing on the page lists the roles, what each one may do, or who holds it, until one person is opened. Not changed here, see D3. |

## Decisions

### D1. A two-factor reset respects the person's standing in every organization

In the reset transaction, after the existing checks (active member of this
organization, not self, owner only by an owner, Helpdesk ceiling, deployment
administrator only by a deployment administrator):

- If the person holds an admin-grade role (owner, admin, network admin, AI
  Agents admin, auditor, AI Gateway admin) through an active membership of any
  other organization, the reset is refused with 403 `forbidden`: "This person
  administers another organization. Only a deployment administrator can reset
  their two-factor authentication."
- A deployment administrator is not bound by this rule; that is already the only
  role with authority across organizations.
- The refusal does not name the other organization.

Single-organization deployments are unaffected. Not changed: within one
organization an admin can still reset another admin (owners stay protected), as
an admin can already change that person's roles.

### D2. Inviting someone with an admin-grade role needs step-up

`CreateInvitation` and resending an invitation run the same step-up as a role
change when any invited role is admin-grade: current password, plus a recent
two-factor check when the account has a factor. Inviting a member, Helpdesk or
AI Gateway viewer stays one step.

- API: the invitation request gains optional `current_password`; a missing or
  wrong one answers the existing step-up refusals (`current_password_required`,
  `invalid_credentials`, `mfa_step_up_required`).
- Console: the Invite user panel shows "Your current password" as soon as an
  admin-grade role is chosen, with the same wording as the role editor.

### D3. The Roles tab (not in this change)

A list of the built-in roles on the Roles tab, with what each may do and who
holds it, was built and is kept on `story/rbac-2-roles-tab`. It is not part of
this change: the 2026-09-09 decision (`S-AI-invite-role-followup-decisions.md`)
removed the aggregate role card from Users and Roles on purpose, and
`userswiring.test.tsx` still asserts the member table on both tabs. Whether a
role reference list is wanted there is the founder's decision.

## Out of scope

Custom roles, group-to-role mapping, SCIM, scoped administrators and temporary
role elevation (RBAC plan phases 2 and 3).

## Verification

Go tests with a real database for D1 and D2 (`TUNNEX_TEST_DATABASE_URL`) and web
tests for D2. Local results on 2026-11-29: `apps/api` `http` RBAC tests, `mfa`
and `invites` with a database; web full suite; web build.

Not walked on a deployment yet.
