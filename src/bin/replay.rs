//! Replay a recorded trace of process events through the engine and print each decision.
//!
//! Usage: replay [--trees-only] <policy.toml> <trace.jsonl>
//! --trees-only hides starts whose parent is not in an agent tree (the agent's own shells, before Claude starts).
//! A trace has one JSON event per line: {"event":"start",...} or {"event":"exit","pid":N}. Lines starting with `#`
//! and blank lines are skipped. Exit status is 0 if every line parsed.
//! A start whose parent was refused prints as CASCADE: enforcement would have prevented it, so the engine is not
//! asked about it.

use pedigree::{recorded_accounts, Engine, Event, Outcome, Policy, Replay, Verdict};
use std::io::BufRead;

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    let trees_only = args.iter().any(|a| a == "--trees-only");
    args.retain(|a| a != "--trees-only");
    if args.len() != 3 {
        eprintln!("usage: replay [--trees-only] <policy.toml> <trace.jsonl>");
        std::process::exit(2);
    }
    // The policy and a local.toml beside it, if any (D31): try local rules on a trace before installing them.
    let (mut policy, local) = Policy::load_with_local(args[1].as_ref()).unwrap_or_else(|e| {
        eprintln!("policy: {e}");
        std::process::exit(2);
    });
    if let Some(l) = local {
        eprintln!("local: {l}");
    }
    // Traces carry the SIDs of the machine they were recorded on: the test VM's (D30).
    policy.resolve_accounts(&recorded_accounts).unwrap_or_else(|e| {
        eprintln!("policy: {e}");
        std::process::exit(2);
    });
    let file = std::fs::File::open(&args[2]).unwrap_or_else(|e| {
        eprintln!("{}: {e}", args[2]);
        std::process::exit(2);
    });

    let mut replay = Replay::new(Engine::new(policy));
    for (n, line) in std::io::BufReader::new(file).lines().enumerate() {
        let line = line.expect("read trace");
        // Windows PowerShell 5.1 writes UTF-8 with a byte-order mark.
        let t = line.trim().trim_start_matches('\u{feff}');
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let ev: Event = serde_json::from_str(&pedigree::recorded_line(t)).unwrap_or_else(|e| {
            eprintln!("{}:{}: {e}", args[2], n + 1);
            std::process::exit(1);
        });
        let (Some(out), Event::Start(s)) = (replay.handle(&ev), &ev) else { continue };
        let (v, reason) = match out {
            Outcome::Cascade { ppid, .. } => ("CASCADE", format!("parent {ppid} was refused")),
            Outcome::Decided(d) => {
                if d.verdict == Verdict::OutOfScope || (trees_only && d.parent == "<untracked>") {
                    continue;
                }
                let v = match d.verdict {
                    Verdict::Allow => "ALLOW",
                    Verdict::Deny => "DENY ",
                    Verdict::AuditDeny => "AUDIT",
                    Verdict::Ask => "ASK  ",
                    Verdict::AuditAsk => "AUDIT-ASK",
                    Verdict::OutOfScope => unreachable!(),
                };
                (v, d.reason)
            }
        };
        let cl: String = s.command_line.chars().take(160).collect();
        let more = if s.command_line.chars().count() > 160 { "..." } else { "" };
        println!("{v} pid {:>6}  {:<28} {cl}{more}", s.pid, reason);
    }
}
