# Security Policy

## Status

This is unaudited code. It has not had an independent third-party security review. See the
"Security status" section of the [README](README.md) for the known limitations.

## Supported versions

Only the latest commit on the default branch is supported. There are no maintained release branches.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub private vulnerability reporting:
open the repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/jimbo111/ctr-drbg-kcmvp/security/advisories/new>).

Do not open a public issue or pull request for a suspected vulnerability.

Please include:

- the commit hash, `rustc --version`, OS and CPU architecture
- the affected function or type
- steps to reproduce (a failing test or a short program is best)
- the expected impact and what the attacker needs (position, privileges, number of queries)

Do not include real keys or personal data in a report.

Reports are handled on a best-effort basis. No response or fix time is promised.

## Scope

In scope:

- the CTR_DRBG, derivation function and entropy health-test code under `src/`

Out of scope:

- test code
- defects in dependencies (report those upstream)
- limitations already listed in the README
