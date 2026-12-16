# Tunnex licensing — what you get, and what happens if a licence expires

One binary. A signed licence key decides the plan at runtime; no key means Community. Updated by LIC-UX-1
([decisions](LIC-UX-1-decisions.md)): SSO sign-in is in every plan, and an expired licence is never worse
than Community.

---

## The plans

| | Community | Trial | Starter | Growth | Scale |
| --- | --- | --- | --- | --- | --- |
| **Gateways** | 1 | 2 | up to 5 | up to 20 | unlimited |
| **Organizations** | 1 | 1 | unlimited | unlimited | unlimited |
| **Users · devices · AI agents** | unlimited | unlimited | unlimited | unlimited | unlimited |

(Server agents enrolled with a join token are nodes and share the gateway count; AI agents and devices do
not.)
| **SSO sign-in** (Google, Microsoft Entra ID, Okta, OpenID Connect) | yes | yes | yes | yes | yes |
| **Directory sync** (Microsoft Entra ID, Google Workspace, Okta) | no | yes | yes | yes | yes |

**Community is the whole product on one gateway** — WireGuard and OpenVPN, the desktop client and CLI,
full-tunnel with kill-switch, the complete Zero Trust policy engine, device posture, device approval, AI
agents, Kubernetes, local auth with MFA, **SSO sign-in with accounts created on first sign-in**, Access
Events, the audit log with a retain-Forever default and optional organization-admin retention controls,
backup/restore.

**Paid plans add:** more gateways · more organizations · directory sync · browser App Access · FQDN
resources · Kubernetes cluster scopes · agent just-in-time access (Scale) · support with an SLA. The trial
carries the Starter set with 2 gateways and 1 organization.

### Bands

| band | gateways | annual |
| --- | --- | --- |
| Starter | up to 5 | $1,500 |
| Growth | up to 20 | $4,500 |
| Scale | unlimited | $12,000 |

**We do not count users or devices.** A 100-person company and a 1,000-person company on the same number of
gateways pay the same. The bill is a function of how many places you run, not how many people you employ.

**The gateway count is every gateway enrolled on the deployment, across all organizations.** A standby
(failover) gateway is a gateway and counts. The limit applies when a gateway is **enrolled**, never to one
already running.

---

## What happens when a licence or trial expires

**Nothing stops when your licence expires.** There is no cliff, and no moment at which your VPN goes down.
And an expired licence is **never worse than having no licence at all**: you can always do at least what
Community can.

| | what changes |
| --- | --- |
| **On expiry** | A notice appears in the console. Everything running keeps working. Directory sync stops **adding** members and keeps removing them — see below |
| **For 90 days after** | Paid capabilities keep working. New devices and AI agents can still be added with no limit. New gateways follow the free Community limit: one can be enrolled only while fewer than 1 is enrolled |
| **After 90 days** | The deployment runs on Community. SSO sign-in keeps working, including for people signing in for the first time |

**Three things never happen, at any point:**

- **A running VPN is never stopped.** Your tunnels stay up.
- **No user is ever blocked** by a licensing state.
- **Running gateways are never stopped.** The limit applies when you **enrol** a gateway, never to one
  already running.

So a customer on Starter with five gateways whose licence expires **keeps all five**, along with
site-to-site, cross-site DNS and gateway failover. They can keep adding devices and AI agents. They cannot
enrol a sixth gateway, because five is already above Community's one. **A fleet that is already built stays
built.** A trial that expires with no gateway enrolled can still enrol one, exactly as Community can.

**Organizations follow the same rule:** after expiry a new organization can be created only within
Community's limit of one. Existing organizations are never removed.

### Directory sync after expiry: additions stop, removals do not

If you use directory sync, once the licence is no longer valid **new members are no longer added from your
directory** — but **removals are still applied.** Someone removed or disabled in your directory still loses
access here.

This is deliberate. **A licence may stop granting access; it must never stop removing it.** Your deployment
keeps contacting your directory for exactly this reason, and the console will say so.

⚠ **If you see "directory sync is partially licensed", that is not an error and nothing is broken.** Do not
disconnect or re-enter the credential to "fix" it — doing so is what would stop the removals.

### SSO after expiry

**Nothing changes.** SSO sign-in is part of Community, so it keeps working after any expiry, including
creating accounts for people who sign in for the first time. (Before LIC-UX-1 SSO stopped at the end of the
grace period and every SSO-only user had to reset a password; that no longer happens.)

---

## Community forever is a supported way to use Tunnex

**Staying on Community is not a degraded state and it is not a trial that ran out.** One gateway, unlimited
users, unlimited devices, the full policy engine, SSO sign-in, indefinitely.

The usual reason to move to a paid plan is a **second site**, a **standby gateway** or **directory sync** —
not a feature you have been locked out of.

⚠ ⛔ **THE COMPETITOR CLAIMS ARE UNVERIFIED AND MUST NOT BE PUBLISHED AS THEY STAND.** Source: Tailscale and
Twingate public pricing pages, **read the week of 2026-08-06, not captured**. Vendor pricing changes without
notice and a stale competitor claim in a sales deck is a correction someone else gets to make in public.
**Before this appears in any outward-facing material: re-read both pages, record the date and the tier
names, and keep a screenshot.** The *structural* claim — that they price per seat and we do not — is the
durable half; the specific tiers are the perishable half.
