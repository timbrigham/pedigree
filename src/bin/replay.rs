//! Replay a recorded trace of process events through the engine and print each decision.
//!
//! Usage: replay [--trees-only] <policy.toml> <trace.jsonl>
//! --trees-only hides starts whose parent is not in an agent tree (the agent's own shells, before Claude starts).
//! A trace has one JSON event per line: {"event":"start",...} or {"event":"exit","pid":N}. Lines starting with `#`
//! and blank lines are skipped. Exit status is 0 if every line parsed.

use agentlock::{Engine, Event, Policy, Verdict};
use std::io::BufRead;

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    let trees_only = args.iter().any(|a| a == "--trees-only");
    args.retain(|a| a != "--trees-only");
    if args.len() != 3 {
        eprintln!("usage: replay [--trees-only] <policy.toml> <trace.jsonl>");
        std::process::exit(2);
    }
    let policy = Policy::load(args[1].as_ref()).unwrap_or_else(|e| {
        eprintln!("policy: {e}");
        std::process::exit(2);
    });
    let file = std::fs::File::open(&args[2]).unwrap_or_else(|e| {
        eprintln!("{}: {e}", args[2]);
        std::process::exit(2);
    });

    let mut engine = Engine::new(policy);
    for (n, line) in std::io::BufReader::new(file).lines().enumerate() {
        let line = line.expect("read trace");
        // Windows PowerShell 5.1 writes UTF-8 with a byte-order mark.
        let t = line.trim().trim_start_matches('\u{feff}');
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let ev: Event = serde_json::from_str(t).unwrap_or_else(|e| {
            eprintln!("{}:{}: {e}", args[2], n + 1);
            std::process::exit(1);
        });
        if let (Some(d), Event::Start(s)) = (engine.handle(&ev), &ev) {
            if d.verdict == Verdict::OutOfScope || (trees_only && d.parent == "<untracked>") {
                continue;
            }
            let v = match d.verdict {
                Verdict::Allow => "ALLOW",
                Verdict::Deny => "DENY ",
                Verdict::AuditDeny => "AUDIT",
                Verdict::OutOfScope => unreachable!(),
            };
            let cl: String = s.command_line.chars().take(160).collect();
            let more = if s.command_line.chars().count() > 160 { "..." } else { "" };
            println!("{v} pid {:>6}  {:<28} {cl}{more}", s.pid, d.reason);
        }
    }
}
