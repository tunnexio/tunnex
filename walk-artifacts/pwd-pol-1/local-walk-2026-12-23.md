# PWD-POL-1 local walk, 2026-12-23

Stack: API built from `story/pwd-pol-1` (go run ./cmd/server) on a fresh
PostgreSQL 16 database (migrated to 266 at boot), Redis 7, console from the same
branch (Vite). Browser: Chrome. Email delivery off (the SMTP-less path).
Test accounts only; credentials not recorded here.

| # | Step | Result |
|---|---|---|
| 1 | First sign-in with the printed one-time credential | Sent to "Set a new password"; forced-change intro shown; rule "At least 12 characters" and the hint under the field. |
| 2 | New password `password1234` | Refused: "This password is too common or easy to guess. Choose a less predictable one." |
| 3 | New password containing the email name (`admin-…`) | Refused: "Do not use your email name or your name in the password." |
| 4 | Acceptable new password | Accepted; went on to create the organization. |
| 5 | Settings, Installation, Password policy | Shown to the server administrator, editable; "Using the defaults". |
| 6 | Save minimum 16 and letters and numbers | "Password policy saved…"; "Using the policy saved here". Audit row `server.password_policy_updated` with from 12/false to 16/true, revision 1. |
| 7 | Invitation (link copied, email off), accept page | Rules read from the server: "At least 16 characters", "Letters and numbers", hint. |
| 8 | Accept with a password containing the invitee's name | Both marks green, server refused: "Do not use your email name or your name in the password." |
| 9 | Accept again with the same link and an acceptable password | "You're in". The refusal did not use up the invitation. |
| 10 | Reset link for the new account (token minted in the walk database, no email), password containing the email name | Refused inside the reset transaction with the same message. |
| 11 | Same reset link, acceptable password | "Password updated". The refusal did not use up the link. |
| 12 | `GET /api/v1/auth/password-policy` without a session | 200 with min 12, max 128, letters and numbers false (before step 6). |

Not walkable here: signup. After the first run this deployment refuses signup
(`signup_closed`); the signup rules are proved by `internal/auth` tests.

Seen: a password under 12 characters sent straight to the API (not through a
form) gets the schema's `validation_failed` text, as recorded in the paper (D7,
known gap).
