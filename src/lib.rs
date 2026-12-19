//! fang-sast (Rust pilot) — core scanning rules.
//! Zero dependencies. Secret values are never echoed in findings.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: &'static str,
    pub file: String,
    pub line: usize,
    pub message: String,
}

const PLACEHOLDERS: &[&str] = &[
    "example", "placeholder", "changeme", "your-", "your_", "xxx", "test", "dummy",
    "sample", "redacted", "<", "${", "process.env", "os.environ", "env::var",
];

fn is_placeholder(value: &str) -> bool {
    let v = value.to_lowercase();
    v.len() < 8 || PLACEHOLDERS.iter().any(|p| v.contains(p))
}

/// Scan one line; returns findings with secret values redacted.
pub fn scan_line(file: &str, lineno: usize, line: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let lower = line.to_lowercase();
    let mut push = |rule, severity, message: String| {
        out.push(Finding { rule, severity, file: file.to_string(), line: lineno, message });
    };

    // Hard-coded secret assignment: key/password/token/secret = "value"
    for key in ["api_key", "apikey", "password", "passwd", "secret", "token", "private_key"] {
        if let Some(pos) = lower.find(key) {
            let rest = &line[pos + key.len()..];
            if let Some(eq) = rest.find(|c| c == '=' || c == ':') {
                let after = rest[eq + 1..].trim_start();
                if let Some(q) = after.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    if let Some(end) = after[1..].find(q) {
                        let value = &after[1..1 + end];
                        if !is_placeholder(value) {
                            push("hardcoded-secret", "high",
                                 format!("Hard-coded {key} assignment (value redacted, {} chars)", value.len()));
                        }
                    }
                }
            }
            break;
        }
    }
    if lower.contains("eval(") || lower.contains("new function(") {
        push("code-eval", "high", "Dynamic code evaluation (eval/Function)".into());
    }
    if (lower.contains("select ") || lower.contains("insert into") || lower.contains("delete from"))
        && (line.contains('+') || line.contains("${") || lower.contains("format!") || lower.contains(".format("))
    {
        push("sql-concat", "high", "SQL query built by string concatenation/format".into());
    }
    if lower.contains(".innerhtml") && (line.contains('+') || line.contains("${")) {
        push("xss-innerhtml", "medium", "innerHTML assigned from dynamic value".into());
    }
    if lower.contains("verify=false") || lower.contains("verify = false")
        || lower.contains("rejectunauthorized: false") || lower.contains("danger_accept_invalid_certs(true)")
    {
        push("tls-verify-off", "high", "TLS certificate verification disabled".into());
    }
    if lower.contains("md5(") || lower.contains("sha1(") || lower.contains("createhash('md5')")
        || lower.contains("createhash(\"md5\")")
    {
        push("weak-hash", "medium", "Weak hash (MD5/SHA1) — use SHA-256+ or a password KDF".into());
    }
    if lower.contains("math.random()") && (lower.contains("token") || lower.contains("password") || lower.contains("secret")) {
        push("insecure-random", "medium", "Math.random used for security value".into());
    }
    out
}

pub fn scan_text(file: &str, text: &str) -> Vec<Finding> {
    text.lines().enumerate()
        .flat_map(|(i, l)| scan_line(file, i + 1, l))
        .collect()
}

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "__pycache__", "vendor", ".venv"];
const TEXT_EXTS: &[&str] = &["py", "js", "ts", "tsx", "jsx", "php", "rb", "go", "rs", "java", "c", "cpp", "cs", "env", "json", "yml", "yaml", "toml", "sh"];

pub fn collect_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if dir.is_file() { out.push(dir); continue; }
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                if p.is_dir() {
                    if !SKIP_DIRS.contains(&name.as_str()) { stack.push(p); }
                } else if p.extension().map(|x| TEXT_EXTS.contains(&x.to_string_lossy().as_ref())).unwrap_or(false)
                    || name == ".env" {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

pub fn scan_path(root: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    for f in collect_files(root) {
        if let Ok(text) = fs::read_to_string(&f) {
            out.extend(scan_text(&f.display().to_string(), &text));
        }
    }
    out
}

pub fn to_json(findings: &[Finding]) -> String {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let items: Vec<String> = findings.iter().map(|f| format!(
        "{{\"rule\":\"{}\",\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"message\":\"{}\"}}",
        f.rule, f.severity, esc(&f.file), f.line, esc(&f.message))).collect();
    format!("[{}]", items.join(","))
}
