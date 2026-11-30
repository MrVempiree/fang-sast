# Security Policy

## Reporting a vulnerability

If you find a security vulnerability in **fang-sast** itself, please report
it responsibly:

- **Email:** mrvempiree@gmail.com
- **Subject:** `[fang-sast] Security report — <short description>`

Please include:

1. What the issue is and where it is (file / rule / line).
2. Steps to reproduce, ideally with a minimal code sample.
3. What impact you think it has.

Do **not** open a public GitHub issue for a vulnerability. You will get a
reply within a few days; once the issue is confirmed and fixed, you will be
credited in the release notes if you want to be.

## Scope

In scope:

- The scanner engine (`fang_sast/`): rules, scanner, CLI, reporters.
- The test fixtures and documentation in this repository.

Out of scope:

- Findings that fang-sast reports about *other* people's code — those are
  the tool working as intended, not vulnerabilities in fang-sast.
- False positives / false negatives in individual rules: those are bugs,
  not security vulnerabilities. Please open a normal GitHub issue for
  them, with a minimal reproducing snippet.

## A note on the test fixtures

`tests/fixtures/vulnerable.py` and `tests/fixtures/vulnerable.js` contain
**intentionally vulnerable code** (and fake credentials) so the test suite
can prove each rule fires. They are lab samples, not real secrets — do not
treat them as findings. The repo's `.sastignore` excludes them from
self-scans for that reason. The test files themselves also contain
vulnerable snippets as strings under test, so a self-scan of this repo
will still report findings in `tests/` — that is expected.
