"""Per-rule positive and negative tests for fang-sast.

Each rule gets at least one positive case (a line that MUST be flagged)
and one negative case (safe code that MUST NOT be flagged).
"""

import os
import tempfile
import unittest

from fang_sast.scanner import scan_file

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


def scan_snippet(code: str, suffix: str = ".py"):
    """Scan a code snippet (one string) and return its findings."""
    with tempfile.NamedTemporaryFile(
        "w", suffix=suffix, delete=False, encoding="utf-8"
    ) as handle:
        handle.write(code)
        path = handle.name
    try:
        return scan_file(path, os.path.basename(path))
    finally:
        os.unlink(path)


def rule_ids(findings):
    return {f.rule_id for f in findings}


class TestSecrets(unittest.TestCase):
    def test_fang101_hardcoded_api_key(self):
        findings = scan_snippet('api_key = "A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL"\n')
        self.assertIn("FANG-101", rule_ids(findings))

    def test_fang101_hardcoded_password(self):
        findings = scan_snippet('password = "Sup3rS3cretP@ssw0rd!"\n')
        self.assertIn("FANG-101", rule_ids(findings))

    def test_fang101_env_var_is_clean(self):
        findings = scan_snippet('api_key = os.environ.get("API_KEY")\n')
        self.assertEqual(findings, [])

    def test_fang101_placeholder_is_clean(self):
        findings = scan_snippet('password = "changeme"\n')
        self.assertEqual(findings, [])

    def test_fang101_js_camelcase_key(self):
        findings = scan_snippet(
            'const apiKey = "A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL";\n', suffix=".js"
        )
        self.assertIn("FANG-101", rule_ids(findings))

    def test_fang102_aws_key(self):
        # Test data: a fake key inside a string literal, not a real
        # credential in this repo -- hence the suppression marker.
        findings = scan_snippet('key = "AKIAIOSFODNN7EXAMPLE"\n')  # fang-sast: ignore
        self.assertIn("FANG-102", rule_ids(findings))
        self.assertEqual(findings[0].severity, "critical")

    def test_fang102_github_token(self):
        findings = scan_snippet(
            'token = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"\n'  # fang-sast: ignore
        )
        self.assertIn("FANG-102", rule_ids(findings))

    def test_fang102_private_key(self):
        # Test data (fake key block in a string) -- see above.
        findings = scan_snippet("key = '-----BEGIN RSA PRIVATE KEY-----'\n")  # fang-sast: ignore
        self.assertIn("FANG-102", rule_ids(findings))

    def test_fang213_hardcoded_secret_key(self):
        findings = scan_snippet('SECRET_KEY = "djang0-insecure-k3y-9f8e7d6c5b4a"\n')
        self.assertIn("FANG-213", rule_ids(findings))
        # SECRET_KEY must not ALSO be reported as a generic hardcoded secret.
        self.assertNotIn("FANG-101", rule_ids(findings))

    def test_fang213_env_secret_key_is_clean(self):
        findings = scan_snippet('SECRET_KEY = os.environ["SECRET_KEY"]\n')
        self.assertEqual(findings, [])

    def test_fang213_env_get_fallback_literal_is_flagged(self):
        # os.environ.get("SECRET_KEY", "literal") still hardcodes the
        # fallback value in source.
        findings = scan_snippet(
            'SECRET_KEY = os.environ.get("SECRET_KEY", '
            '"hardcoded-fallback-123")\n'
        )
        self.assertIn("FANG-213", rule_ids(findings))
        self.assertNotIn("FANG-101", rule_ids(findings))

    def test_fang213_env_get_without_fallback_is_clean(self):
        findings = scan_snippet(
            'SECRET_KEY = os.environ.get("SECRET_KEY")\n'
        )
        self.assertEqual(findings, [])


class TestInjection(unittest.TestCase):
    def test_fang201_sql_concat(self):
        findings = scan_snippet(
            'cursor.execute("SELECT * FROM users WHERE id = " + user_id)\n'
        )
        self.assertIn("FANG-201", rule_ids(findings))

    def test_fang201_sql_percent_format_single_quotes(self):
        # The old pattern hardcoded a double quote as the closing quote,
        # so %-formatting in single quotes was silently missed.
        findings = scan_snippet(
            "cursor.execute('SELECT * FROM users WHERE id = %s' % user_id)\n"
        )
        self.assertIn("FANG-201", rule_ids(findings))

    def test_fang201_sql_concat_single_quotes_non_select(self):
        # Single-quoted concatenation of a non-SELECT statement was
        # missed too (the keyword-based fallback only knew SELECT etc.).
        findings = scan_snippet("cursor.execute('DROP TABLE ' + table)\n")
        self.assertIn("FANG-201", rule_ids(findings))

    def test_fang201_sql_executemany_concat(self):
        findings = scan_snippet(
            'cursor.executemany("DROP TABLE " + table)\n'
        )
        self.assertIn("FANG-201", rule_ids(findings))

    def test_fang201_parameterised_percent_is_clean(self):
        # '%s' as a bound parameter placeholder is not string formatting.
        findings = scan_snippet(
            "cursor.execute('SELECT * FROM t WHERE id = %s', (user_id,))\n"
        )
        self.assertEqual(findings, [])

    def test_fang201_sql_fstring(self):
        findings = scan_snippet(
            'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        )
        self.assertIn("FANG-201", rule_ids(findings))

    def test_fang201_parameterised_is_clean(self):
        findings = scan_snippet(
            'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n'
        )
        self.assertEqual(findings, [])

    def test_fang202_innerhtml(self):
        findings = scan_snippet("el.innerHTML = userInput;\n", suffix=".js")
        self.assertIn("FANG-202", rule_ids(findings))

    def test_fang202_insert_adjacent_html(self):
        # insertAdjacentHTML parses its argument as HTML, like innerHTML.
        findings = scan_snippet(
            "el.insertAdjacentHTML('beforeend', userHtml);\n", suffix=".js"
        )
        self.assertIn("FANG-202", rule_ids(findings))

    def test_fang202_textcontent_is_clean(self):
        findings = scan_snippet("el.textContent = userInput;\n", suffix=".js")
        self.assertEqual(findings, [])

    def test_fang203_document_write(self):
        findings = scan_snippet("document.write(userInput);\n", suffix=".js")
        self.assertIn("FANG-203", rule_ids(findings))

    def test_fang204_eval(self):
        findings = scan_snippet("eval(userInput)\n")
        self.assertIn("FANG-204", rule_ids(findings))

    def test_fang204_new_function(self):
        findings = scan_snippet(
            'const fn = new Function("return " + userInput);\n', suffix=".js"
        )
        self.assertIn("FANG-204", rule_ids(findings))

    def test_fang204_json_parse_is_clean(self):
        findings = scan_snippet("data = json.loads(user_input)\n")
        self.assertEqual(findings, [])

    def test_fang208_os_system(self):
        findings = scan_snippet('os.system("ls " + user_input)\n')
        self.assertIn("FANG-208", rule_ids(findings))

    def test_fang208_shell_true(self):
        findings = scan_snippet(
            'subprocess.run("rm -rf " + path, shell=True)\n'
        )
        self.assertIn("FANG-208", rule_ids(findings))

    def test_fang208_bare_popen_shell_true(self):
        # `from subprocess import Popen` style: the bare name with
        # shell=True is the same risk and was missed.
        findings = scan_snippet("Popen('ls ' + user_input, shell=True)\n")
        self.assertIn("FANG-208", rule_ids(findings))

    def test_fang208_bare_run_shell_true(self):
        findings = scan_snippet('run("ls " + user_input, shell=True)\n')
        self.assertIn("FANG-208", rule_ids(findings))

    def test_fang208_arg_list_is_clean(self):
        findings = scan_snippet('subprocess.run(["ls", "-l"], shell=False)\n')
        self.assertEqual(findings, [])

    def test_fang208_js_exec(self):
        # Bare exec( is FANG-204's pattern, not FANG-208's: one construct,
        # one finding. child_process.exec is the FANG-208 case in JS.
        findings = scan_snippet('exec("ls " + userInput);\n', suffix=".js")
        self.assertEqual(rule_ids(findings), {"FANG-204"})

    def test_fang208_js_child_process_exec(self):
        # child_process.exec( is FANG-208's alone -- FANG-204's bare-exec
        # pattern must not double-report the same call.
        findings = scan_snippet(
            'child_process.exec("ls " + userInput);\n', suffix=".js"
        )
        self.assertEqual(rule_ids(findings), {"FANG-208"})

    def test_fang208_js_execfile_is_clean(self):
        findings = scan_snippet(
            'execFile("ls", ["-l", dir], callback);\n', suffix=".js"
        )
        self.assertEqual(findings, [])

    def test_fang215_render_template_string(self):
        findings = scan_snippet(
            'render_template_string("<h1>" + name + "</h1>")\n'
        )
        self.assertIn("FANG-215", rule_ids(findings))

    def test_fang215_render_template_is_clean(self):
        findings = scan_snippet('render_template("hello.html", name=name)\n')
        self.assertEqual(findings, [])


class TestDeserializationCrypto(unittest.TestCase):
    def test_fang205_pickle_loads(self):
        findings = scan_snippet("data = pickle.loads(user_input)\n")
        self.assertIn("FANG-205", rule_ids(findings))

    def test_fang205_yaml_load_without_loader(self):
        findings = scan_snippet('config = yaml.load(open("config.yaml"))\n')
        self.assertIn("FANG-205", rule_ids(findings))

    def test_fang205_yaml_load_unsafe_loader(self):
        # yaml.load() WITH an explicitly unsafe Loader is as bad as no
        # Loader at all; the old pattern only matched the no-Loader form.
        findings = scan_snippet(
            "config = yaml.load(stream, Loader=yaml.Loader)\n"
        )
        self.assertIn("FANG-205", rule_ids(findings))
        findings = scan_snippet(
            "config = yaml.load(stream, Loader=yaml.UnsafeLoader)\n"
        )
        self.assertIn("FANG-205", rule_ids(findings))

    def test_fang205_yaml_load_safe_loader_is_clean(self):
        findings = scan_snippet(
            "config = yaml.load(stream, Loader=yaml.SafeLoader)\n"
        )
        self.assertEqual(findings, [])
        findings = scan_snippet(
            "config = yaml.load(stream, Loader=yaml.FullLoader)\n"
        )
        self.assertEqual(findings, [])

    def test_fang205_yaml_safe_load_is_clean(self):
        findings = scan_snippet('config = yaml.safe_load(open("config.yaml"))\n')
        self.assertEqual(findings, [])

    def test_fang206_md5(self):
        findings = scan_snippet("h = hashlib.md5(data).hexdigest()\n")
        self.assertIn("FANG-206", rule_ids(findings))

    def test_fang206_hashlib_new_md5(self):
        # hashlib.new("md5", ...) picks the algorithm by name and was missed.
        findings = scan_snippet('h = hashlib.new("md5", data).hexdigest()\n')
        self.assertIn("FANG-206", rule_ids(findings))

    def test_fang206_hashlib_new_sha256_is_clean(self):
        findings = scan_snippet(
            'h = hashlib.new("sha256", data).hexdigest()\n'
        )
        self.assertEqual(findings, [])

    def test_fang206_sha256_is_clean(self):
        findings = scan_snippet("h = hashlib.sha256(data).hexdigest()\n")
        self.assertEqual(findings, [])

    def test_fang206_js_md5(self):
        findings = scan_snippet(
            'const h = crypto.createHash("md5").update(d).digest("hex");\n',
            suffix=".js",
        )
        self.assertIn("FANG-206", rule_ids(findings))

    def test_fang207_des(self):
        findings = scan_snippet("cipher = DES.new(key, DES.MODE_ECB)\n")
        self.assertIn("FANG-207", rule_ids(findings))

    def test_fang210_random_token(self):
        findings = scan_snippet("token = random.randint(100000, 999999)\n")
        self.assertIn("FANG-210", rule_ids(findings))

    def test_fang210_secrets_is_clean(self):
        findings = scan_snippet("token = secrets.token_hex(16)\n")
        self.assertEqual(findings, [])

    def test_fang210_math_random(self):
        findings = scan_snippet("const x = Math.random();\n", suffix=".js")
        self.assertIn("FANG-210", rule_ids(findings))


class TestMisconfigAndNetwork(unittest.TestCase):
    def test_fang209_requests_variable_url(self):
        findings = scan_snippet("resp = requests.get(user_url)\n")
        self.assertIn("FANG-209", rule_ids(findings))

    def test_fang209_requests_request_variable_url(self):
        # requests.request("GET", url) takes the URL second and was missed.
        findings = scan_snippet('resp = requests.request("GET", user_url)\n')
        self.assertIn("FANG-209", rule_ids(findings))

    def test_fang209_requests_request_literal_url_is_clean(self):
        findings = scan_snippet(
            'resp = requests.request("GET", "https://example.com")\n'
        )
        self.assertEqual(findings, [])

    def test_fang209_literal_url_is_clean(self):
        findings = scan_snippet(
            'resp = requests.get("https://api.example.com/health")\n'
        )
        self.assertEqual(findings, [])

    def test_fang209_js_fetch_variable(self):
        findings = scan_snippet("const r = await fetch(userUrl);\n", suffix=".js")
        self.assertIn("FANG-209", rule_ids(findings))

    def test_fang211_debug_true(self):
        findings = scan_snippet("app.run(debug=True)\n")
        self.assertIn("FANG-211", rule_ids(findings))

    def test_fang211_debug_false_is_clean(self):
        findings = scan_snippet("app.run(debug=False)\n")
        self.assertEqual(findings, [])

    def test_fang212_verify_false(self):
        findings = scan_snippet(
            'requests.get("https://example.com", verify=False)\n'
        )
        self.assertIn("FANG-212", rule_ids(findings))

    def test_fang212_reject_unauthorized_false(self):
        findings = scan_snippet(
            "const a = new https.Agent({ rejectUnauthorized: false });\n",
            suffix=".js",
        )
        self.assertIn("FANG-212", rule_ids(findings))

    def test_fang214_jwt_no_verify(self):
        findings = scan_snippet(
            'jwt.decode(token, options={"verify_signature": False})\n'
        )
        self.assertIn("FANG-214", rule_ids(findings))

    def test_fang214_jwt_alg_none(self):
        # algorithms=["none"] accepts unsigned tokens -- a forger only
        # needs to set alg: none. The old patterns missed this entirely.
        findings = scan_snippet(
            'jwt.decode(token, key, algorithms=["none"])\n'
        )
        self.assertIn("FANG-214", rule_ids(findings))
        findings = scan_snippet(
            'jwt.verify(token, key, { algorithms: ["none"] });\n',
            suffix=".js",
        )
        self.assertIn("FANG-214", rule_ids(findings))

    def test_fang214_jwt_verified_is_clean(self):
        findings = scan_snippet(
            'jwt.decode(token, key=PUBLIC_KEY, algorithms=["RS256"])\n'
        )
        self.assertEqual(findings, [])

    def test_fang216_wildcard_cors(self):
        findings = scan_snippet(
            'CORS(app, origins="*")\n'
        )
        self.assertIn("FANG-216", rule_ids(findings))

    def test_fang216_wildcard_cors_dict_form(self):
        # Flask-CORS dict form: {"origins": "*"} -- the old patterns
        # only knew the origins="*" keyword form.
        findings = scan_snippet(
            'CORS(app, resources={r"/*": {"origins": "*"}})\n'
        )
        self.assertIn("FANG-216", rule_ids(findings))

    def test_comment_lines_are_not_flagged(self):
        findings = scan_snippet(
            '# os.system("ls") is dangerous, do not use it\n'
            '# api_key = "A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL"\n'
        )
        self.assertEqual(findings, [])


class TestFixtureFiles(unittest.TestCase):
    """End-to-end checks against the real fixture files in tests/fixtures."""

    def test_vulnerable_python_fixture(self):
        path = os.path.join(FIXTURES_DIR, "vulnerable.py")
        findings = scan_file(path, "vulnerable.py")
        self.assertEqual(len(findings), 20)
        self.assertEqual(
            rule_ids(findings),
            {
                "FANG-101", "FANG-201", "FANG-205", "FANG-206", "FANG-208",
                "FANG-209", "FANG-210", "FANG-211", "FANG-212", "FANG-213",
                "FANG-214", "FANG-215",
            },
        )

    def test_clean_python_fixture(self):
        path = os.path.join(FIXTURES_DIR, "clean.py")
        self.assertEqual(scan_file(path, "clean.py"), [])

    def test_vulnerable_js_fixture(self):
        path = os.path.join(FIXTURES_DIR, "vulnerable.js")
        findings = scan_file(path, "vulnerable.js")
        self.assertEqual(len(findings), 24)
        self.assertEqual(
            rule_ids(findings),
            {
                "FANG-101", "FANG-102", "FANG-202", "FANG-203", "FANG-204",
                "FANG-206", "FANG-208", "FANG-209", "FANG-210", "FANG-211",
                "FANG-212", "FANG-214",
            },
        )

    def test_clean_js_fixture(self):
        path = os.path.join(FIXTURES_DIR, "clean.js")
        self.assertEqual(scan_file(path, "clean.js"), [])

    def test_finding_fields(self):
        path = os.path.join(FIXTURES_DIR, "vulnerable.py")
        findings = scan_file(path, "vulnerable.py")
        first = findings[0]
        self.assertTrue(first.rule_id.startswith("FANG-"))
        self.assertIn(first.severity, ("critical", "high", "medium", "low"))
        self.assertTrue(first.file.endswith(".py"))
        self.assertGreaterEqual(first.line, 1)
        self.assertTrue(first.evidence)
        self.assertTrue(first.fix)
        self.assertTrue(first.cwe.startswith("CWE-"))


class TestSecretAssignmentShapes(unittest.TestCase):
    """FANG-101 must catch secrets however the assignment is written."""

    def test_annotated_assignment(self):
        findings = scan_snippet(
            'api_key: str = "A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL"\n')
        self.assertIn("FANG-101", rule_ids(findings))

    def test_dict_literal_entry(self):
        findings = scan_snippet(
            'config = {"api_key": "A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL"}\n')
        self.assertIn("FANG-101", rule_ids(findings))

    def test_dict_literal_single_quotes(self):
        findings = scan_snippet(
            "config = {'password': 'Sup3rS3cretP@ssw0rd!'}\n")
        self.assertIn("FANG-101", rule_ids(findings))

    def test_js_object_literal(self):
        findings = scan_snippet(
            'const cfg = {apiKey: "A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL"};\n',
            suffix=".js")
        self.assertIn("FANG-101", rule_ids(findings))

    def test_env_get_fallback_literal_is_a_secret(self):
        # os.environ.get("ENV", "fallback") hardcodes the fallback value.
        findings = scan_snippet(
            'api_key = os.environ.get("API_KEY", '
            '"A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL")\n')
        self.assertIn("FANG-101", rule_ids(findings))

    def test_dict_literal_placeholder_is_clean(self):
        findings = scan_snippet('config = {"api_key": "changeme"}\n')
        self.assertEqual(findings, [])


class TestStringsAndCommentsAreData(unittest.TestCase):
    """Dangerous-looking text inside strings, docstrings and comments is
    data, not code, and must not be flagged."""

    def test_docstring_content_is_not_flagged(self):
        findings = scan_snippet(
            '"""\n'
            "Example of what not to do:\n"
            '    os.system("rm -rf /")\n'
            "    eval(user_input)\n"
            '"""\n'
            "x = 1\n"
        )
        self.assertEqual(findings, [])

    def test_code_after_docstring_still_scanned(self):
        findings = scan_snippet(
            '"""\n'
            '    os.system("rm -rf /")\n'
            '"""\n'
            'os.system("ls")\n'
        )
        self.assertIn("FANG-208", rule_ids(findings))

    def test_js_block_comment_is_not_flagged(self):
        findings = scan_snippet(
            "/*\n"
            ' os.system("ls");\n'
            " eval(userInput);\n"
            "*/\n"
            "var x = 1;\n",
            suffix=".js",
        )
        self.assertEqual(findings, [])

    def test_code_after_block_comment_still_scanned(self):
        findings = scan_snippet(
            "/* os.system(\"ls\"); */\n"
            "eval(userInput);\n",
            suffix=".js",
        )
        self.assertIn("FANG-204", rule_ids(findings))

    def test_dangerous_call_inside_a_string_is_not_flagged(self):
        findings = scan_snippet('x = "eval(userInput)"\n')
        self.assertEqual(findings, [])

    def test_trailing_comment_is_not_flagged(self):
        findings = scan_snippet('x = 1  # os.system("ls")\n')
        self.assertEqual(findings, [])

    def test_rule_description_mention_is_not_flagged(self):
        # A string that merely describes eval() is not a call to it.
        findings = scan_snippet(
            'title = "Dangerous eval() / code execution from string"\n')
        self.assertEqual(findings, [])

    def test_dict_key_string_does_not_hide_real_finding(self):
        # {"verify_signature": False} really does disable verification.
        findings = scan_snippet(
            'jwt.decode(token, options={"verify_signature": False})\n')
        self.assertIn("FANG-214", rule_ids(findings))

    def test_suppression_comment_silences_the_line(self):
        findings = scan_snippet(
            'os.system("ls")  # fang-sast: ignore\n')
        self.assertEqual(findings, [])

    def test_suppression_comment_can_target_one_rule(self):
        findings = scan_snippet(
            'eval(user_input); os.system("ls")  # fang-sast: ignore=FANG-204\n')
        self.assertEqual(rule_ids(findings), {"FANG-208"})


if __name__ == "__main__":
    unittest.main()
