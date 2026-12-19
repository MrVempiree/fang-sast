use fang_sast::{scan_line, scan_text, to_json};

#[test]
fn detects_hardcoded_secret_and_redacts() {
    let f = scan_line("a.py", 1, "api_key = \"sk-live-1234567890abcdef\"");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule, "hardcoded-secret");
    assert!(!f[0].message.contains("sk-live"));
}
#[test]
fn ignores_placeholder_secret() {
    assert!(scan_line("a.py", 1, "api_key = \"your-api-key-here\"").is_empty());
    assert!(scan_line("a.py", 1, "password = \"changeme123\"").is_empty());
}
#[test]
fn detects_eval() {
    assert_eq!(scan_line("a.js", 2, "eval(userInput)")[0].rule, "code-eval");
}
#[test]
fn detects_sql_concat() {
    let f = scan_line("a.py", 3, "q = \"SELECT * FROM users WHERE id=\" + uid");
    assert!(f.iter().any(|x| x.rule == "sql-concat"));
}
#[test]
fn safe_sql_not_flagged() {
    assert!(scan_line("a.py", 3, "cur.execute(\"SELECT * FROM users WHERE id=?\", (uid,))").is_empty());
}
#[test]
fn detects_innerhtml_xss() {
    assert!(scan_line("a.js", 1, "el.innerHTML = '<b>' + name").iter().any(|x| x.rule == "xss-innerhtml"));
}
#[test]
fn detects_tls_verify_off() {
    assert!(scan_line("a.py", 1, "requests.get(url, verify=False)").iter().any(|x| x.rule == "tls-verify-off"));
}
#[test]
fn detects_weak_hash() {
    assert!(scan_line("a.py", 1, "h = md5(data)").iter().any(|x| x.rule == "weak-hash"));
}
#[test]
fn detects_insecure_random_for_token() {
    assert!(scan_line("a.js", 1, "const token = Math.random()").iter().any(|x| x.rule == "insecure-random"));
}
#[test]
fn clean_line_no_findings() {
    assert!(scan_line("a.py", 1, "x = compute_total(items)").is_empty());
}
#[test]
fn scan_text_line_numbers() {
    let f = scan_text("a.js", "const a = 1;\neval(x);\nconst b = 2;");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].line, 2);
}
#[test]
fn json_output_shape() {
    let f = scan_text("a.js", "eval(x)");
    let j = to_json(&f);
    assert!(j.starts_with("[{\"rule\":\"code-eval\""));
}
