# REL-CI-1: a tagged release waits for the website's installer sync instead of failing

Status: on `story/rel-ci-1`.

## Why

The CI run of the tags v0.1.56, v0.1.57 and v0.1.58 each failed at the last
step of `release-assets`, "Verify deployed platform installers before tagged
release promotion", and passed when the failed job was run again later.

| # | What happens | Cause |
|---|---|---|
| 1 | The step compares `get.tunnex.io` with the tag's source and fails at once when they differ. | By design: a release must not become latest while the public launcher runs another source. |
| 2 | The public launcher changes only when a pull request in the website repository is merged and the website has deployed. | That pull request is opened by this same workflow (`sync-installer-site`), for the same commit, and is reviewed by a person. |
| 3 | For v0.1.58 the pull request was opened at 09:22:46 and the check ran at about 09:24. | The check runs one to two minutes after the request it depends on is created. No one can review, merge and deploy in that time. A tag pushed right after a merge to main therefore always fails its first run. |
| 4 | The failure says "deploy its installer sync before promoting the tagged release". | It does not say where the pull request is or that the job must be run again. |

Nothing was wrong with any of the three releases.

## Decisions

### D1. The check waits

`deploy/verify-installer-site.sh` reads `TUNNEX_INSTALLER_SITE_WAIT_SECONDS`
(whole seconds, 0 to 7200, default 0). When the public installers are
unavailable or do not match, it tries again every 30 seconds
(`TUNNEX_INSTALLER_SITE_INTERVAL_SECONDS`) until that time has passed.

The tagged release step sets the wait to 45 minutes. The job's time limit goes
from 15 to 75 minutes.

Without the setting the script fails at once, as before.

### D2. What is compared does not change

The same bytes are fetched from the same public addresses with no credentials
and compared in the same way. A release is promoted only after a comparison
that passed; a wait that ends leaves the release a draft, as a failure did.
Review of the website pull request stays with a person.

### D3. The job says what it is waiting for

On the first try that does not match, one notice on the run:

"Waiting for get.tunnex.io to serve this release. Merge the pull request "sync
platform installers from Tunnex 6799ed3" in tunnexio/tunnex-web; this job
continues by itself once the website has deployed (up to 2700 seconds)."

When the wait ends: the last comparison's error, and "waited 2700 seconds for
the public installers; merge the installer sync pull request for (source) in
tunnexio/tunnex-web, then re-run this job".

### D4. The source check means the same in every locale

The script sets `LC_ALL=C`. Its check for a lowercase hexadecimal source used
a character range, which in some locales also matches capital letters; the
existing test for that failed on macOS and passed on the CI runner.

## Found and not changed here

- The website pull request is still merged by hand. Merging it automatically
  when its checks pass would remove the wait; that is a decision about who
  reviews what the public installer runs, and it is in the website repository.
- A main build and a tag of the same commit each send the sync request.
- Older sync pull requests stay open on the website when a newer one is
  merged; merging an old one would move the public launcher back.

## Verification

`ruby deploy/verify-installer-site_test.rb`: a site that serves the source on
the third try passes after waiting, with one notice; the same site fails at
once without a wait; a wait that ends fails with the instruction and leaves
the release a draft; values that are not bounded whole seconds are refused
before any request; the workflow step sets 2700 seconds inside the job's time
limit. The earlier tests pass unchanged.

Local results on 2026-12-01: that file (12 tests). Not run: a real tagged
release; the next tag is the first.
