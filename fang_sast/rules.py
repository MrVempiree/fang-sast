"""fang-sast rule definitions.

Every rule is a small, auditable dataclass: an id, a severity, the
languages it applies to, one or more regexes, a CWE reference and fix
guidance. Rules are intentionally conservative -- a pattern only fires
when the line itself shows the dangerous construct, so the scanner
stays quiet on clean code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True)
class Rule:
    """A single static-analysis rule."""

    rule_id: str
    title: str
    severity: str  # critical | high | medium | low
    category: str
    cwe: str
    languages: tuple[str, ...]  # "py", "js"
    patterns: tuple[str, ...]  # regexes, searched per line
    fix: str
    description: str = ""


# ---------------------------------------------------------------------------
# Generic secret patterns (checked separately from the regex rules, because
# they need entropy / placeholder filtering that a bare regex cannot do).
# ---------------------------------------------------------------------------

# Well-known key/token formats -- these are always findings, never
# placeholders, so they are matched exactly.
KNOWN_SECRET_FORMATS: tuple[tuple[str, str], ...] = (
    (r"AKIA[0-9A-Z]{16}", "AWS access key ID"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub personal access token"),
    (r"gho_[A-Za-z0-9]{36}", "GitHub OAuth token"),
    (r"github_pat_[A-Za-z0-9_]{22,}", "GitHub fine-grained token"),
    (r"sk-[A-Za-z0-9]{20,}", "OpenAI / generic secret key"),
    (r"sk_live_[A-Za-z0-9]{16,}", "Stripe live secret key"),
    (r"rk_live_[A-Za-z0-9]{16,}", "Stripe restricted key"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key material"),
    (r"AIza[0-9A-Za-z_-]{35}", "Google API key"),
)

# Variable names that suggest a credential is being assigned a literal.
SECRET_VAR_NAMES = (
    "api_key", "apikey", "apiKey", "api_secret", "apiSecret",
    "secret_key", "secretKey", "access_key", "access_token", "accessToken",
    "auth_token", "authToken", "client_secret", "clientSecret",
    "password", "passwd", "pwd", "private_key", "privateKey",
    "db_password", "dbPassword", "db_pass", "token",
)

# Values that are obviously placeholders / examples, never real secrets.
PLACEHOLDER_VALUES = {
    "", "changeme", "change-me", "password", "your-password",
    "your_api_key", "your-api-key", "example", "test", "testing",
    "todo", "xxx", "xxxx", "123456", "12345678", "admin", "secret",
    "placeholder", "none", "null", "fake", "dummy", "sample",
}


def looks_like_secret(value: str) -> bool:
    """Heuristic: is a quoted literal plausibly a real secret?

    Requires a minimum length and a mix of character classes, and
    rejects well-known placeholder values. This keeps the rule quiet
    on ``password = "changeme"`` while still catching real keys.
    """
    v = value.strip().strip("\"'")
    if v.lower() in PLACEHOLDER_VALUES:
        return False
    if len(v) < 8:
        return False
    classes = 0
    if any(c.islower() for c in v):
        classes += 1
    if any(c.isupper() for c in v):
        classes += 1
    if any(c.isdigit() for c in v):
        classes += 1
    if any(not c.isalnum() for c in v):
        classes += 1
    return classes >= 2


RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="FANG-101",
        title="Hardcoded secret or credential",
        severity="high",
        category="secrets",
        cwe="CWE-798",
        languages=("py", "js"),
        patterns=(),
        fix="Move the secret to an environment variable or a secrets manager "
            "(e.g. os.environ / process.env) and rotate the exposed value; "
            "never commit real credentials.",
        description="A credential variable is assigned a literal string that "
                    "looks like a real secret.",
    ),
    Rule(
        rule_id="FANG-102",
        title="Known secret/token format in source",
        severity="critical",
        category="secrets",
        cwe="CWE-798",
        languages=("py", "js"),
        patterns=(),
        fix="Revoke the exposed key/token immediately, remove it from the "
            "code and from git history, and load it from a secrets manager.",
        description="A value matching a well-known key format (AWS, GitHub, "
                    "Stripe, Slack, private key, ...) was found in source.",
    ),
    Rule(
        rule_id="FANG-201",
        title="SQL query built by string concatenation",
        severity="high",
        category="injection",
        cwe="CWE-89",
        languages=("py", "js"),
        patterns=(
            # cursor.execute("SELECT ..." + var) / % var / f-string / .format(
            # Single- and double-quoted strings alike: the old patterns
            # hardcoded a double quote as the closing quote, so
            # execute('SELECT ...' % var) and execute('...' + var) for a
            # non-SELECT keyword were silently missed.
            r"""\bexecute(?:many)?\s*\(\s*(?:["'][^"']*["']\s*\+|f["'][^"']*\{|["'][^"']*["']\s*%\s*|\.format\s*\()""",
            r"""\bquery\s*\(\s*(?:["'][^"']*["']\s*\+|["'][^"']*["']\s*%\s*|f["'][^"']*\{|`[^`]*\$\{)""",
            r"""\bexecute(?:many)?\s*\(\s*f["']""",
            r"""["']\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+""",
            r"""["']\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{""",
        ),
        fix="Use parameterised queries / prepared statements (e.g. "
            "cursor.execute('SELECT ... WHERE id = %s', (user_id,)) or an "
            "ORM). Never build SQL by concatenating user input.",
        description="SQL is assembled with string concatenation or "
                    "interpolation, which lets attacker input break out of "
                    "the query.",
    ),
    Rule(
        rule_id="FANG-202",
        title="XSS sink: innerHTML assignment",
        severity="high",
        category="xss",
        cwe="CWE-79",
        languages=("js",),
        patterns=(
            r"""\.innerHTML\s*=""",
            r"""\.outerHTML\s*=""",
            # insertAdjacentHTML parses its argument as HTML, exactly like
            # an innerHTML assignment.
            r"""\binsertAdjacentHTML\s*\(""",
        ),
        fix="Use textContent for plain text, or a sanitizer (e.g. DOMPurify) "
            "before assigning HTML. Never assign untrusted data to innerHTML.",
        description="Untrusted data assigned to innerHTML/outerHTML is "
                    "rendered as HTML and can execute attacker JavaScript.",
    ),
    Rule(
        rule_id="FANG-203",
        title="XSS sink: document.write / writeln",
        severity="high",
        category="xss",
        cwe="CWE-79",
        languages=("js",),
        patterns=(
            r"""document\.write(ln)?\s*\(""",
        ),
        fix="Build DOM nodes with createElement/textContent instead of "
            "document.write, and never pass untrusted data to it.",
        description="document.write renders its argument as HTML, enabling "
                    "cross-site scripting when the data is attacker-controlled.",
    ),
    Rule(
        rule_id="FANG-204",
        title="Dangerous eval() / code execution from string",
        severity="high",
        category="injection",
        cwe="CWE-95",
        languages=("py", "js"),
        patterns=(
            r"""\beval\s*\(""",
            # Bare exec( only: a method call like child_process.exec( is
            # FANG-208's, and listing both double-reported the same line.
            r"""(?<!\.)\bexec\s*\(""",
            r"""new\s+Function\s*\(""",
            r"""setTimeout\s*\(\s*["'`]""",
            r"""setInterval\s*\(\s*["'`]""",
        ),
        fix="Do not execute strings as code. Parse data with JSON.parse / "
            "ast.literal_eval, or restructure so no dynamic code is needed.",
        description="eval()/exec()/new Function() execute a string as code; "
                    "attacker-controlled input becomes arbitrary code "
                    "execution.",
    ),
    Rule(
        rule_id="FANG-205",
        title="Unsafe deserialization",
        severity="high",
        category="deserialization",
        cwe="CWE-502",
        languages=("py", "js"),
        patterns=(
            r"""pickle\.(loads?|load)\s*\(""",
            r"""marshal\.(loads?|load)\s*\(""",
            r"""shelve\.open\s*\(""",
            r"""yaml\.load\s*\(\s*[^,)]*\)""",  # yaml.load() without a Loader
            # yaml.load() WITH an explicitly unsafe Loader is just as bad
            # as no Loader at all (SafeLoader / FullLoader stay clean).
            r"""yaml\.load\s*\([^)]*Loader\s*=\s*(yaml\.)?(Loader|UnsafeLoader)\b""",
            r"""yaml\.unsafe_load\s*\(""",
        ),
        fix="Use a safe format (JSON) or, for YAML, yaml.safe_load(). Never "
            "unpickle / unmarshal data you did not create yourself.",
        description="Deserializing untrusted data with pickle/marshal or "
                    "yaml.load without a safe Loader can execute arbitrary "
                    "code.",
    ),
    Rule(
        rule_id="FANG-206",
        title="Weak hash (MD5 / SHA-1)",
        severity="medium",
        category="crypto",
        cwe="CWE-327",
        languages=("py", "js"),
        patterns=(
            r"""hashlib\.(md5|sha1)\s*\(""",
            # hashlib.new("md5", ...) picks the algorithm by name.
            r"""hashlib\.new\s*\(\s*["'](md5|sha1)["']""",
            r"""createHash\s*\(\s*["'](md5|sha1)["']\s*\)""",
            r"""\bmd5\s*\(""",
        ),
        fix="Use SHA-256 or better for integrity, and a dedicated password "
            "hash (bcrypt, argon2, scrypt) for passwords. MD5/SHA-1 are "
            "broken.",
        description="MD5 and SHA-1 are cryptographically broken; they must "
                    "not be used for passwords or security-critical hashes.",
    ),
    Rule(
        rule_id="FANG-207",
        title="Weak cipher or mode (DES / ECB)",
        severity="high",
        category="crypto",
        cwe="CWE-327",
        languages=("py", "js"),
        patterns=(
            r"""\bDES\b""",
            r"""\bECB\b""",
            r"""Cipher\.new\s*\([^)]*MODE_ECB""",
            r"""createCipher\s*\(\s*["']des""",
        ),
        fix="Use AES-256-GCM (or ChaCha20-Poly1305) via a maintained crypto "
            "library. DES is broken and ECB leaks plaintext structure.",
        description="DES and ECB-mode encryption are broken and must not be "
                    "used.",
    ),
    Rule(
        rule_id="FANG-208",
        title="Command injection: shell execution",
        severity="high",
        category="injection",
        cwe="CWE-78",
        languages=("py", "js"),
        patterns=(
            r"""os\.system\s*\(""",
            r"""os\.popen\s*\(""",
            r"""subprocess\.\w+\s*\([^)]*shell\s*=\s*True""",
            # `from subprocess import Popen` style: the bare function name
            # with shell=True is the same risk (the shell=True anchor
            # keeps this from matching ordinary calls).
            r"""\b(Popen|check_output|check_call|call|run)\s*\([^)]*shell\s*=\s*True""",
            r"""commands\.getoutput\s*\(""",
            r"""child_process\.(exec|execSync|spawnSync)\s*\(""",
            r"""require\s*\(\s*["']child_process["']\s*\)\s*\.\s*exec""",
            r"""\bexecSync\s*\(""",  # JS only (no such builtin in Python).
            # NOTE: bare exec( is deliberately NOT listed here -- it is
            # FANG-204's pattern, and listing it here double-reported the
            # same line as both FANG-204 and FANG-208.
        ),
        fix="Avoid the shell entirely: use subprocess.run([...]) with an "
            "argument list (shell=False), or Node's execFile/spawn with an "
            "argv array, and validate/allowlist any input.",
        description="Running a shell command built from (possibly user) "
                    "input lets an attacker inject extra commands.",
    ),
    Rule(
        rule_id="FANG-209",
        title="SSRF-prone fetch of a variable URL",
        severity="medium",
        category="ssrf",
        cwe="CWE-918",
        languages=("py", "js"),
        patterns=(
            r"""requests\.(get|post|put|delete|head)\s*\(\s*(?!["'])[A-Za-z_][A-Za-z0-9_]*""",
            # requests.request("GET", url): same variable-URL risk, with
            # the method as the first argument and the URL second.
            r"""requests\.request\s*\(\s*["'][^"']*["']\s*,\s*(?!["'])[A-Za-z_][A-Za-z0-9_]*""",
            r"""urllib\.request\.urlopen\s*\(\s*(?!["'])[A-Za-z_][A-Za-z0-9_]*""",
            r"""\bhttpx\.(get|post)\s*\(\s*(?!["'])[A-Za-z_][A-Za-z0-9_]*""",
            r"""\bfetch\s*\(\s*(?!["'`])[A-Za-z_][A-Za-z0-9_]*""",
            r"""axios\.(get|post)\s*\(\s*(?!["'`])[A-Za-z_][A-Za-z0-9_]*""",
        ),
        fix="Validate the URL against an allowlist of hosts/schemes and block "
            "private/link-local addresses (e.g. 169.254.169.254, 10/8, "
            "172.16/12, 192.168/16, ::1) before fetching it.",
        description="Fetching a URL that comes from a variable (often user "
                    "input) without validation can let an attacker reach "
                    "internal services (SSRF).",
    ),
    Rule(
        rule_id="FANG-210",
        title="Insecure randomness for security use",
        severity="medium",
        category="crypto",
        cwe="CWE-338",
        languages=("py", "js"),
        patterns=(
            r"""random\.(random|randint|choice|randrange)\s*\(""",
            r"""Math\.random\s*\(\s*\)""",
        ),
        fix="Use secrets / crypto.randomBytes (Python: secrets.token_hex, "
            "secrets.choice; JS: crypto.getRandomValues / randomBytes) for "
            "tokens, passwords and anything security-sensitive.",
        description="random / Math.random are not cryptographically secure; "
                    "tokens or secrets generated with them are predictable.",
    ),
    Rule(
        rule_id="FANG-211",
        title="Debug mode left enabled",
        severity="medium",
        category="misconfiguration",
        cwe="CWE-489",
        languages=("py", "js"),
        patterns=(
            r"""\.run\s*\([^)]*debug\s*=\s*True""",
            r"""^\s*DEBUG\s*=\s*True""",
            r"""app\.debug\s*=\s*True""",
            r"""FLASK_ENV\s*=\s*["']development["']""",
            r"""NODE_ENV\s*=\s*["']development["']""",
        ),
        fix="Disable debug mode in production (debug=False, DEBUG=False, "
            "NODE_ENV=production). Debug mode can leak stack traces and "
            "enable a debugger console.",
        description="Debug mode enabled in shipped code can expose stack "
                    "traces, environment data and an interactive debugger.",
    ),
    Rule(
        rule_id="FANG-212",
        title="TLS verification disabled",
        severity="high",
        category="misconfiguration",
        cwe="CWE-295",
        languages=("py", "js"),
        patterns=(
            r"""verify\s*=\s*False""",
            r"""rejectUnauthorized\s*:\s*false""",
            r"""NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']""",
            r"""ssl\._create_unverified_context\s*\(""",
            r"""check_hostname\s*=\s*False""",
        ),
        fix="Keep TLS verification enabled. If a self-signed cert is needed "
            "in development, pin that specific CA instead of disabling "
            "verification.",
        description="Disabling TLS certificate verification allows "
                    "man-in-the-middle attacks on HTTPS traffic.",
    ),
    Rule(
        rule_id="FANG-213",
        title="Hardcoded Flask/Django secret key",
        severity="high",
        category="secrets",
        cwe="CWE-798",
        languages=("py",),
        patterns=(
            r"""SECRET_KEY\s*=\s*["'][^"']{8,}["']""",
            # SECRET_KEY = os.environ.get("SECRET_KEY", "literal") still
            # hardcodes the fallback value in source -- same exposure as
            # a plain literal (an env lookup with NO fallback stays clean).
            r"""SECRET_KEY\s*=\s*os\.environ\.get\s*\([^,]+,\s*["'][^"']{8,}["']""",
            r"""app\.secret_key\s*=\s*os\.environ\.get\s*\([^,]+,\s*["'][^"']{8,}["']""",
            r"""app\.config\s*\[\s*["']SECRET_KEY["']\s*\]\s*=\s*os\.environ\.get\s*\([^,]+,\s*["'][^"']{8,}["']""",
            r"""app\.secret_key\s*=\s*["'][^"']{8,}["']""",
            r"""app\.config\s*\[\s*["']SECRET_KEY["']\s*\]\s*=\s*["'][^"']{8,}["']""",
        ),
        fix="Load SECRET_KEY from an environment variable or secrets manager. "
            "A leaked app secret key lets an attacker forge sessions.",
        description="A framework secret key is hardcoded in source; anyone "
                    "with the code can forge signed sessions/cookies.",
    ),
    Rule(
        rule_id="FANG-214",
        title="JWT verification disabled",
        severity="high",
        category="auth",
        cwe="CWE-347",
        languages=("py", "js"),
        patterns=(
            r"""verify_signature["']?\s*[:=]\s*(False|false)""",
            r"""jwt\.decode\s*\([^)]*verify\s*[:=]\s*(False|false)""",
            # algorithms=["none"] accepts unsigned tokens -- forging a
            # token is then just a matter of setting alg: none.
            r"""algorithms\s*[:=]\s*\[[^\]]*["'](?i:none)["']""",
        ),
        fix="Always verify JWT signatures against the trusted key/algorithm. "
            "Never accept tokens without verification.",
        description="JWT signature verification is disabled, so anyone can "
            "forge a token and impersonate any user.",
    ),
    Rule(
        rule_id="FANG-215",
        title="Template injection sink (render_template_string / unescaped)",
        severity="high",
        category="injection",
        cwe="CWE-94",
        languages=("py", "js"),
        patterns=(
            r"""\brender_template_string\s*\(""",
            r"""\bjinja2\.Template\s*\(""",
            r"""<%-\s*[^%]*%>""",  # EJS unescaped output
            r"""\{\{\{\s*[^}]*\}\}\}""",  # Handlebars triple-stache (unescaped)
        ),
        fix="Render templates from files with autoescaping on, and pass user "
            "data as variables -- never build a template string from user "
            "input.",
        description="Rendering a template built from (possibly user) input "
                    "is server-side template injection.",
    ),
    Rule(
        rule_id="FANG-216",
        title="CORS allows any origin with credentials",
        severity="medium",
        category="misconfiguration",
        cwe="CWE-942",
        languages=("py", "js"),
        patterns=(
            r"""Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']""",
            r"""CORS\s*\(\s*[^)]*origins\s*=\s*["']\*["']""",
            # Flask-CORS dict form: CORS(app, resources={r"/*":
            # {"origins": "*"}}) -- the key/value form, not origins=.
            r"""origins["']?\s*[:=]\s*["']\*["']""",
            r"""allow_origins\s*=\s*\[\s*["']\*["']\s*\]""",
            r"""origin\s*:\s*["']\*["']""",
        ),
        fix="Allowlist the exact origins your app needs, and never combine "
            "'*' with credentials. Set Access-Control-Allow-Credentials only "
            "for trusted origins.",
        description="A wildcard CORS origin can let any website read "
            "responses from your API (and, with credentials, act as the "
            "user).",
    ),
    Rule(
        rule_id="FANG-217",
        title="XXE-prone XML parsing (external entities enabled)",
        severity="high",
        category="injection",
        cwe="CWE-611",
        languages=("py",),
        patterns=(
            # lxml with entity resolution / DTD loading / network on.
            r"""XMLParser\s*\([^)]*resolve_entities\s*=\s*True""",
            r"""XMLParser\s*\([^)]*load_dtd\s*=\s*True""",
            r"""XMLParser\s*\([^)]*no_network\s*=\s*False""",
            # minidom/sax do not resolve external entities by default;
            # explicitly turning the feature on is the dangerous form.
            r"""setFeature\s*\([^)]*external-general-entities["']\s*,\s*True""",
            r"""setFeature\s*\([^)]*external-parameter-entities["']\s*,\s*True""",
        ),
        fix="Parse untrusted XML with defusedxml, or an lxml parser with "
            "resolve_entities=False, load_dtd=False and no_network=True "
            "(the lxml defaults) -- never enable external entities on "
            "attacker-controlled documents.",
        description="XML parsers that resolve external entities let a "
            "crafted document read local files and make server-side "
            "requests (XXE).",
    ),
    Rule(
        rule_id="FANG-218",
        title="Archive extraction without path-traversal filter (Zip/Tar Slip)",
        severity="high",
        category="path-traversal",
        cwe="CWE-22",
        languages=("py",),
        patterns=(
            # extractall() with no filter= argument: archive member
            # names like ../../etc/cron.d/x are written verbatim.
            # The negative lookahead excludes the safe
            # extractall(filter="data") form.
            r"""\.extractall\s*\((?![^)]*filter\s*=)[^)]*\)""",
        ),
        fix="Extract with tarfile's data filter "
            "(extractall(filter='data'), Python 3.12+) or validate every "
            "member path stays inside the destination directory before "
            "writing it.",
        description="Extracting an untrusted archive without a path "
            "filter lets member names containing ../ write files "
            "anywhere the process can write (Zip Slip / Tar Slip).",
    ),
)

# Pre-compile for speed.
_COMPILED: dict[str, list[re.Pattern[str]]] = {
    rule.rule_id: [re.compile(p) for p in rule.patterns] for rule in RULES
}

_RULES_BY_ID: dict[str, Rule] = {rule.rule_id: rule for rule in RULES}

_KNOWN_SECRET_RES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(p), label) for p, label in KNOWN_SECRET_FORMATS
]

# A credential variable assigned a literal. Matches plain assignments
# (``api_key = "..."``), annotated assignments (``api_key: str = "..."``),
# dict / object-literal entries (``{"api_key": "..."}``), and an
# ``os.environ.get("ENV", "fallback")`` whose *fallback* is a literal
# (``os.environ.get("ENV")`` with no fallback is clean -- the value comes
# from the environment, not the source). The name may be quoted, as in a
# dict literal; the value must be a quoted literal.
_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)["']?(?P<name>"""
    + "|".join(SECRET_VAR_NAMES)
    + r""")["']?"""
    r"""\s*(?::\s*[A-Za-z_][A-Za-z0-9_\[\], ]*)?"""  # optional type annotation
    r"""\s*[:=]\s*"""
    r"""(?:os\.environ\.get\s*\(\s*["'][^"']+["']\s*,\s*)?"""
    r"""["'](?P<value>[^"']+)["']"""
)

# SECRET_KEY-style assignment is covered by FANG-213; exclude those names
# from the generic assignment rule to avoid double-reporting.
_SECRET_ASSIGN_EXCLUDE = {"secret_key"}


def get_rule(rule_id: str) -> Rule | None:
    return _RULES_BY_ID.get(rule_id)


def list_rules() -> list[Rule]:
    return list(RULES)


__all__ = [
    "Rule", "RULES", "SEVERITIES", "SEVERITY_RANK",
    "get_rule", "list_rules", "looks_like_secret",
    "KNOWN_SECRET_FORMATS", "SECRET_VAR_NAMES",
]
