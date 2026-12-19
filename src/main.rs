use std::path::Path;
use std::process::exit;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let path = args.iter().find(|a| !a.starts_with("--")).map(|s| s.as_str()).unwrap_or(".");
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("fang-sast — fast SAST scanner by Lavish Gangwar\nUsage: fang-sast [path] [--json]\nExit 1 when high-severity findings exist.");
        return;
    }
    let findings = fang_sast::scan_path(Path::new(path));
    if json {
        println!("{}", fang_sast::to_json(&findings));
    } else {
        for f in &findings {
            println!("[{}] {} {}:{} — {}", f.severity.to_uppercase(), f.rule, f.file, f.line, f.message);
        }
        println!("{} finding(s)", findings.len());
    }
    if findings.iter().any(|f| f.severity == "high") { exit(1); }
}
