# AUTH-SEC-1: a limit on failed password sign-ins

Status: on `story/auth-sec-1`.

## Why

Found in the Observe review (see `OBS-SEC-1-decisions.md`): `POST
/api/v1/auth/login` checks a password as often as it is asked. The second step
(two-factor code) has an attempt cap and the step-up password has a budget; the
first password check has none. An account without two-factor authentication can
be guessed at the speed of the password hash.

## Decisions

### D1. Failed sign-ins are limited per account and address, and per address

| Budget | Counts | Limit |
|---|---|---|
| Account and address | failed sign-ins for one email from one address | 10 in 15 minutes |
| Address | failed sign-ins from one address, any email | 50 in 15 minutes |

- Only failures are counted: a wrong password, an unknown email, an account with
  no password, a deactivated account. A successful sign-in clears the account
  and address budget.
- While a budget is spent, sign-in from that address answers 429
  `sign_in_rate_limited` with `Retry-After`, before the password is looked at.
  The answer is the same whether or not the email has an account.
- The account budget is tied to the address on purpose. A limit on the account
  alone would let anyone lock a person out by guessing against their email.
  Guessing one account from many addresses is slowed by the hash and, with
  OBS-SEC-1, visible in the audit log; it is not stopped here.
- The address is the caller's address through the trusted proxy chain, the same
  one the audit log records. Callers whose address is unknown share one budget.
- The email is normalised and hashed in the key, so the store holds no
  addresses of people and a caller cannot grow it with long input.
- The window starts at the first failure and is kept in the session store, so
  every replica sees the same count. If the store cannot be read, sign-in is
  refused (503): a sign-in that could not be counted could not have created a
  session either.

### D3. A refused sign-in is audited

With OBS-SEC-1 in place, a sign-in refused by the limit writes
`auth.sign_in_failed` with reason `rate_limited` when the email belongs to an
account, under the same one-row-per-account-per-minute bound. It is written
after the answer, so the refusal takes the same time for an email with and
without an account.

### D2. The sign-in page says how long to wait

The page shows "Too many failed sign-ins. Try again in N minutes." from the
answer, in place of "invalid email or password".

## Out of scope

Single sign-on (the provider limits it), the two-factor step (it has its own
cap), CAPTCHA, and locking an account.

## Verification

Go tests for the store budgets and the sign-in handler (a database and a local
Redis stand-in), a web test for D2.

Local results on 2026-11-29: `http`, `session`, `auth` and `mfa` against a
migrated database; web full suite (279 files).

### Walk on the test deployment

Commit `b5942de2` (the sign-in handler and the store budgets on the test
deployment's API), 2026-11-29, through the public address and its proxy.

| Check | Result |
|---|---|
| Twelve wrong sign-ins for one email with no account | ten times 401 `invalid_credentials`, then 429 `sign_in_rate_limited`, "Too many failed sign-ins. Try again in 15 minutes.", `Retry-After: 890` |
| Another email from the same address, straight after | 401 `invalid_credentials`: not limited |
| Keys in the session store | one for the address, one per email with a hash in place of the email |

Not walked: the address budget of fifty, and the reset after a successful
sign-in; covered by tests.
