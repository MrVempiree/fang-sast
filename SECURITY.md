# Security Policy

## Reporting a vulnerability

If you find a security issue in fang-sast (Rust) itself, please open a GitHub
issue describing the problem, or contact the maintainer via
[github.com/MrVempiree](https://github.com/MrVempiree). Please do not include
real secret values in reports — redact them.

## Scope and safety

- The scanner only reads files; it never executes scanned code.
- Secret values are redacted in all output (text and JSON).
- Use it only on code you own or are authorised to test.
