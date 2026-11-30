# UPG-UX-2: an expired gateway certificate says what really helps, and stops an upgrade only when nothing else will

Status: on `story/upg-ux-2`.

## Why

UPG-UX-1 left three things out: a gateway whose certificate expired has no
"enroll again" action, nothing says that agent certificates last 48 hours, and
the upgrade runner can write a state the API rejects. Reading the code for them
on `main` (7bc39351) showed that the first two rest on a statement that is no
longer true.

| # | Where | What is wrong |
|---|---|---|
| 1 | Gateway health, Sites, the upgrade card, the host preflight | All say an expired certificate "cannot reconnect" and that the only way back is to enroll the gateway again. That was true when the kind was added. Since then the agent renews an expired certificate by itself: it proves it holds the key the control plane recorded and gets a new certificate for the same gateway (`POST /api/v1/agent/rekey`, the agent checks every 5 minutes). A running gateway that can reach the control plane is back within minutes with no one doing anything. |
| 2 | The same places | The advice is harmful. Enrolling again creates a new gateway: the site binding, the address and the history of the old one are gone. The administrator is told to destroy a gateway that would have recovered when it was switched on. |
| 3 | One-click upgrade | An expired certificate stops the upgrade (UPG-UX-1 D1, and the host preflight). So a gateway that is only switched off blocks every upgrade until it is revoked. This is what stopped the demo deployment's upgrade. |
| 4 | The 48 hours | A control plane that is off for more than 48 hours finds every gateway with an expired certificate. With row 1 they recover by themselves, so the alarming note that was planned would be wrong too. |
| 5 | Upgrade runner | A request the runner cannot read is answered with a status that has `request_id=unknown` and an empty source. The API refuses that file as invalid and answers 503 `host_upgrade_state_invalid` to every reader, so the console shows an error instead of "the request was not accepted". |

One case is still as bad as the old text says: a gateway enrolled before the
control plane recorded gateway keys has nothing to prove itself with. Its
re-key is refused, and enrolling again is the only way. The control plane knows
which gateways these are (`nodes.cert_public_key` is empty).

## Decisions

### D1. Two cases, told apart

An active gateway whose certificate has expired is one of:

- **Renews by itself**: the control plane has its key on record. It gets a new
  certificate as soon as its agent is running and can reach the control plane.
  That it has not means it is stopped or cut off.
- **Cannot renew**: no key on record. It must be enrolled again.

`upgradecheck.Classify` sorts them into `CertExpired` (cannot renew) and
`CertExpiredRenewable`. The gateway facts gain "has a recorded key".

### D2. Only "cannot renew" stops an upgrade

`Fleet.Blocked()` counts `CertExpired`, not `CertExpiredRenewable`. The host
preflight and the console readiness use the same function, as before.

A gateway that renews by itself is listed without blocking: it is not harmed by
the upgrade, it receives the new release's policy when it is back, and stopping
the upgrade for it forces the administrator to revoke it.

The host runs the preflight of the release that is installed, and the console
of that release reads the same code, so the two agree in every release. The
change takes effect on the first upgrade started from a release that has it:
upgrading to that release is still checked by the old rule.

### D3. The words

| Where | Before | Now |
|---|---|---|
| Health label (gateways, sites) | "certificate expired, re-enroll this gateway" | "certificate expired, gateway not reconnecting" |
| Its explanation | "Only re-enrolment recovers this." | "A running gateway renews an expired certificate by itself within minutes. This one has not: start its agent or check that it can reach the control plane. Enroll it again only if it was enrolled before gateway keys were recorded, or revoke it if it is gone." |
| Upgrade card, renews by itself (does not block) | "gw-a cannot reconnect ... Revoke it and enroll it again, or the upgrade will stop." | "gw-a is not connected: its certificate expired 3 days ago. It renews by itself when its agent runs and can reach the control plane. It will get this release when it is back." |
| Upgrade card, cannot renew (blocks) | the same sentence | "gw-b cannot reconnect: its certificate expired 3 days ago and it has no key on record to renew with. Enroll it again, or revoke it." |
| Host preflight, cannot renew | "... will not recover on their own; RE-ENROLL them" | names only the gateways that cannot renew; the others are listed as not connected and do not fail the check |

The health kind keeps its API name `cert_expired_cannot_reconnect`; clients
that read it are not broken.

The readiness answer gains one finding kind,
`certificate_expired_renewable`, not blocking.

### D4. No 48 hour warning

Not added. Certificates lasting 48 hours is not something an administrator has
to act on now that a running gateway renews an expired one.

### D5. A request the runner refused is readable

The API accepts the runner's refusal status: `state=failed`,
`reason_code=invalid_request`, with `request_id=unknown` and an empty source.
It is returned as a failed upgrade with that reason and no request identifier.
The console shows "The upgrade request was not accepted by the server. Nothing
was changed. Request it again." Any other file with an unknown identifier or
an empty source is still refused as invalid.

Fixed in the API so that it also works with the runner already installed. No
host script is changed.

## Found and not changed here

- No "get a new certificate now" action in the console: the agent's own check
  runs every 5 minutes and after a restart, which is the action.
- The control plane does not record refused re-key attempts per gateway, so the
  console cannot say "it tried and was refused".
- `Meta.upgrade.preflight_state` is always "required".
- Updating a gateway's agent from the console.
- Enrolling again still creates a new gateway; there is no way to put a new
  key on an existing one from the console.

## Verification

Go: `internal/upgradecheck` (the two cases, what blocks), `cmd/preflight`
(text), `internal/http` with a real database (readiness kinds),
`internal/hostupgrade` (the refusal status). Web: the sentences, the card with
a renewable gateway not blocking, the health label.
