# DEPS-1: Go 1.26.12, golang.org/x/net 0.64.0 and pion/dtls 3.1.14

Status: on `story/deps-1`.

## Why

The Security workflow failed on `main` (0fa40f19) on 2026-12-12 in all four
`govulncheck (blocking)` jobs. The change merged just before it (UPG-UX-4) is
console code only. The same workflow passed on `main` on 2026-12-07: the
advisories were published in between.

| Module | Reachable findings | Found in | Fixed in |
|---|---|---|---|
| apps/api | GO-2026-7052, 7051, 7049, 7039, 7037 | Go 1.26.11 (`net/http`, `mime/multipart`), `golang.org/x/net` 0.60.0 | Go 1.26.12, `x/net` 0.64.0 |
| apps/cli | GO-2026-7052, 7051, 7049, 7037 | the same | the same |
| apps/operator | GO-2026-7052, 7051, 7049, 7039, 7037 | the same | the same |
| apps/node | the above and GO-2026-7069, 7068, 7066, 7057, 7056, 7040 | the same and `github.com/pion/dtls/v3` 3.1.8 | the same and `pion/dtls` 3.1.14 |

govulncheck lists only findings that our code reaches, so each of these is in
what we ship.

## Decisions

### D1. The pinned Go patch release moves from 1.26.11 to 1.26.12

Everywhere it is pinned: the six `go.mod` files, the workflows, the Dockerfiles
(by tag and digest), the Makefile, the dev container, the sandbox package and
image checks and their tests, the CI gates test and the READMEs that name the
version. Earlier decision papers that mention 1.26.11 are history and are not
edited.

The image digest is the registry's digest of `golang:1.26.12-alpine`
(`sha256:d8fb4fff…85dd`), read from the registry. The same reading returns the
digest that was pinned for `1.26.11-alpine`, so the method is the one that
produced the earlier pin.

### D2. `golang.org/x/net` 0.64.0 in every module that has it

0.64.0 is the first release with the fix. It is not the newest (0.65.0): the
smallest move that removes the findings.

### D3. `github.com/pion/dtls/v3` 3.1.14 in `apps/node`

The version of the open dependency update (#165), which this replaces.

### D4. No code is changed

Only versions, digests and the modules' lock files.

## Found and not changed here

- `apps/ai-engine` builds with Go 1.27.2 and is not in the govulncheck matrix.
- `deploy/ai-gateway/installed-walk` and `rotation-proof` use Go 1.25.13 images
  for their fixtures.
- Advisories appear between two runs of the same commit. The weekly scheduled
  run is what finds them when nothing is merged.

## Verification

Local, 2026-12-12, with Go 1.26.12: `govulncheck ./...` (v1.8.0, the workflow's
version) reports no vulnerabilities in `apps/api`, `apps/node` (both for
Linux), `apps/cli`, `apps/operator` and `apps/app-proxy`; `go build ./...` and
`go vet ./...` pass in each (for Linux in `apps/api` and `apps/node`, which have
Linux-only packages).

Also local: the tests of `apps/cli`, `apps/app-proxy` and
`packages/apptransport`, and the sandbox package and image tests. The CI gates
test (`deploy/ci-gates_test.mjs`) has the same 18 failures on this laptop with
and without this change; it passes in CI.

Not run locally: the image builds with the new digest, the full API suite and
the gateway agent's tests (Linux). CI runs them.
