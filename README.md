# fang-sast

Fast SAST scanner by **Lavish Gangwar** — Cybersecurity Researcher.

Rust security tool: a single
static binary with zero dependencies and no runtime install needed. It scans a
codebase recursively for hard-coded secrets and dangerous patterns, prints
redacted evidence, and exits `1` when high-severity findings exist, so it can
gate CI.

## Usage

```bash
cargo build --release
./target/release/fang-sast [path] [--json]
./target/release/fang-sast --help
```

- `path` defaults to the current directory.
- `--json` prints findings as JSON for tooling/CI parsing.
- Exit code `1` when any high-severity finding exists, otherwise `0`.
- Skips `.git`, `node_modules`, and `target` directories.

## Rules

| Rule | What it catches |
| --- | --- |
| Hard-coded secret | Secret-looking assignments (placeholder-aware; the value is always redacted in output) |
| Code eval | `eval(...)` / `Function(...)` dynamic code execution |
| SQL concatenation | SQL strings built by string concatenation |
| XSS sink | `innerHTML` assignment |
| TLS verify off | Disabled TLS certificate verification |
| Weak hash | MD5 / SHA1 used for security purposes |
| Insecure random | Non-cryptographic random for security values |

## Demo

Real output captured on 2026-12-21 by running the tool locally against a
throwaway `demo/app.js` containing a hard-coded `api_key` assignment,
`eval(userInput)`, and an `innerHTML` assignment (no real secret — the
value is redacted in the output):

```text
$ cargo run --quiet -- ./demo
[HIGH] hardcoded-secret ./demo/app.js:1 — Hard-coded api_key assignment (value redacted, 28 chars)
[HIGH] code-eval ./demo/app.js:2 — Dynamic code evaluation (eval/Function)
[MEDIUM] xss-innerhtml ./demo/app.js:3 — innerHTML assigned from dynamic value
3 finding(s)
$ echo $?
1
```

## Tests

```bash
cargo test
```

12 tests, all passing.

## Authorised use

Use this tool only on code you own or are authorised to test. It is a
defensive scanner: it reads files and reports patterns; it never executes the
code it scans and never prints secret values.

## License

MIT © Lavish Gangwar. See [LICENSE](LICENSE).
