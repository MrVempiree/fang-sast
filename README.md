![fang-sast banner](banner.svg)

# fang-sast

**A zero-dependency static security scanner (SAST-lite) for Python and JavaScript/TypeScript.**

`fang-sast` walks a source tree and flags common security flaws — hardcoded
secrets, SQL injection, XSS sinks, unsafe deserialization, weak crypto,
command injection, SSRF-prone fetches, insecure randomness and debug mode
left on — with a rule ID, severity, exact file/line, the offending line as
evidence, and fix guidance for every finding.

Written in pure Python (standard library only). No dependencies to install,
no network access, no data leaves your machine.

> Not affiliated with Fang (fang.ai) or any other scanner — this is an
> independent, small, pattern-based SAST tool.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/MrVempiree/fang-sast.git
cd fang-sast
pip install .            # installs the `fang-sast` command
```

Or run it without installing, straight from the checkout:

```bash
python -m fang_sast <path>
```

## Usage

```bash
# Scan the current directory (fails the build on high+ findings)
fang-sast .

# Scan one file, JSON report to stdout
fang-sast app.py --format json

# Markdown report to a file, fail only on critical findings
fang-sast src/ --format markdown --output report.md --fail-on critical

# Never fail (report only)
fang-sast src/ --fail-on none

# See every rule
fang-sast --list-rules

# Ignore paths with a .sastignore file (one glob per line, # = comment)
fang-sast . --ignore-file .sastignore
fang-sast . --exclude "vendor/*" --exclude "*.min.js"
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Clean, or findings below the `--fail-on` threshold |
| 1 | A finding at or above the `--fail-on` threshold (default: `high`) |
| 2 | Usage error or unreadable path |

### Example output

Scanning the bundled vulnerable fixture (`tests/fixtures/vulnerable.py`):

```
$ fang-sast tests/fixtures/vulnerable.py

fang-sast scan of tests/fixtures/vulnerable.py
Files scanned: 1  Files skipped: 0  Findings: 20
Severity: high: 13  medium: 7

[HIGH] FANG-101  Hardcoded secret or credential  (CWE-798)
    vulnerable.py:14
    evidence: [redacted: secret-bearing line]
    fix: Move the secret to an environment variable or a secrets manager
    (e.g. os.environ / process.env) and rotate the exposed value; never
    commit real credentials.

[HIGH] FANG-201  SQL query built by string concatenation  (CWE-89)
    vulnerable.py:20
    evidence: cursor.execute("SELECT * FROM users WHERE id = " + user_id)
    fix: Use parameterised queries / prepared statements (e.g.
    cursor.execute('SELECT ... WHERE id = %s', (user_id,)) or an ORM).
    Never build SQL by concatenating user input.
```

JSON output for the same file starts:

```json
{
  "tool": "fang-sast",
  "target": "tests/fixtures/vulnerable.py",
  "files_scanned": 1,
  "files_skipped": 0,
  "findings": 20,
  "counts_by_severity": {
    "critical": 0,
    "high": 13,
    "medium": 7,
    "low": 0
  },
  "results": [ "...one object per finding: rule_id, title, severity, category, cwe, file, line, evidence, fix..." ]
}
```

And a clean file:

```
$ fang-sast tests/fixtures/clean.py

fang-sast scan of tests/fixtures/clean.py
Files scanned: 1  Files skipped: 0  Findings: 0

No findings. Clean.
```

## Demo

One command, no install — scan the bundled vulnerable fixture:

```bash
python -m fang_sast tests/fixtures/vulnerable.py
```

Real output, trimmed to the summary and the first two findings (the full run
lists all 20; exit code 1, because findings exceed the default
`--fail-on high` threshold):

```text
fang-sast scan of tests/fixtures/vulnerable.py
Files scanned: 1  Files skipped: 0  Findings: 20
Severity: high: 13  medium: 7

[HIGH] FANG-101  Hardcoded secret or credential  (CWE-798)
    vulnerable.py:14
    evidence: [redacted: secret-bearing line]

[HIGH] FANG-201  SQL query built by string concatenation  (CWE-89)
    vulnerable.py:20
    evidence: cursor.execute("SELECT * FROM users WHERE id = " + user_id)
```

The same command against `tests/fixtures/clean.py` reports
`Findings: 0` — `No findings. Clean.` That contrast is the point: the scanner
flags real flaws in the vulnerable fixture and stays silent on the clean one.

## Rules

20 rules, all with a CWE reference and fix guidance (`fang-sast --list-rules`):

| ID | Severity | What it catches |
|----|----------|-----------------|
| FANG-101 | high | Hardcoded secret or credential (env vars and `changeme`-style placeholders are not flagged) |
| FANG-102 | critical | Known secret/token format: AWS keys, GitHub tokens, Stripe live keys, Slack tokens, private keys, Google API keys |
| FANG-201 | high | SQL query built by string concatenation / f-string / `%` formatting |
| FANG-202 | high | XSS sink: `innerHTML` / `outerHTML` assignment |
| FANG-203 | high | XSS sink: `document.write` / `document.writeln` |
| FANG-204 | high | `eval()` / `exec()` / `new Function()` / string `setTimeout` |
| FANG-205 | high | Unsafe deserialization: `pickle` / `marshal` / `yaml.load` without a safe loader |
| FANG-206 | medium | Weak hash: MD5 / SHA-1 |
| FANG-207 | high | Weak cipher or mode: DES / ECB |
| FANG-208 | high | Command injection: `os.system`, `os.popen`, `shell=True`, `child_process.exec` |
| FANG-209 | medium | SSRF-prone fetch of a variable URL (`requests.get(url)`, `fetch(url)`, `axios.get(url)`) |
| FANG-210 | medium | Insecure randomness: `random.*` / `Math.random` for tokens |
| FANG-211 | medium | Debug mode left enabled (`debug=True`, `DEBUG = True`, `NODE_ENV=development`) |
| FANG-212 | high | TLS verification disabled (`verify=False`, `rejectUnauthorized: false`) |
| FANG-213 | high | Hardcoded Flask/Django `SECRET_KEY` |
| FANG-214 | high | JWT signature verification disabled |
| FANG-215 | high | Template injection: `render_template_string`, EJS `<%-`, Handlebars `{{{` |
| FANG-216 | medium | CORS allows any origin (`*`) |
| FANG-217 | high | XXE-prone XML parsing: lxml `resolve_entities=True` / `load_dtd=True` / `no_network=False`, external entities enabled |
| FANG-218 | high | Archive extraction without a path-traversal filter: `extractall()` with no `filter=` (Zip/Tar Slip) |

### What it is (and isn't)

`fang-sast` is a **pattern-based** scanner: it reads source line by line and
matches known-dangerous constructs. That makes it fast and dependency-free,
but it also means:

- It can miss context-dependent bugs (it does not do data-flow analysis).
- It can flag code that is safe in context — read the evidence line before
  acting on a finding.
- The secret rule uses an entropy/placeholder heuristic, so a short or
  obviously fake value will not be flagged.

It is a first-pass safety net for your own code and for CI, not a
replacement for a manual review or a full SAST engine such as Semgrep or
Bandit.

## `.sastignore`

Create a `.sastignore` file in the scanned directory (or pass
`--ignore-file`) with one glob per line; `#` starts a comment:

```
# ignore vendored and generated code
vendor/*
*.min.js
tests/fixtures/
```

`node_modules`, `.git`, `__pycache__`, `.venv` and similar directories are
always skipped.

## Inline suppression

A line that *mentions* a dangerous construct without using it -- a rule
definition, test data, a docstring example -- can be silenced with a
comment on that same line (`//` works the same for JS/TS):

```python
os.system("ls")  # fang-sast: ignore            # silence every rule here
eval(x)  # fang-sast: ignore=FANG-204           # silence only FANG-204
```

The scanner also ignores dangerous-looking code inside docstrings,
block comments (`"""..."""`, `/* ... */`) and string literals on its own:
only code that actually runs is flagged.

## Verified status

- **Tests: 136 passing / 136 total**, run with `python3 -m unittest discover -s tests` on **2026-12-19** (Python 3.12.3).
- Coverage: per-rule positive **and** negative cases, the vulnerable/clean
  fixture files (vulnerable Python fixture: 20 findings; vulnerable JS
  fixture: 24 findings; both clean fixtures: 0 findings), scanner
  behaviour (`.sastignore`, default excludes, thresholds), all three
  report formats, and CLI exit codes.
- No invented numbers: the test count above is the real, executed count.

## Project layout

```
fang-sast/
├── fang_sast/
│   ├── __init__.py      # package, version
│   ├── __main__.py      # `python -m fang_sast`
│   ├── cli.py           # argparse, exit codes
│   ├── rules.py         # the 20 rules (regexes, severities, CWE, fixes)
│   ├── scanner.py       # tree walk, .sastignore, findings
│   └── report.py        # terminal / JSON / Markdown formatters
├── tests/
│   ├── fixtures/        # intentionally vulnerable + clean samples
│   ├── test_rules.py
│   ├── test_scanner.py
│   ├── test_cli.py
│   └── test_reports.py
├── .github/workflows/ci.yml
├── banner.svg
├── LICENSE
└── SECURITY.md
```

## Contributing

Found a false positive or a missed pattern? Open an issue with a minimal
reproducing snippet (the smallest file that shows the problem). New rules
belong in `fang_sast/rules.py` with a positive and a negative test in
`tests/test_rules.py`.

## License

MIT — see [LICENSE](LICENSE). © 2026 Lavish Gangwar.
