//! Watch mode (decisions D25) against the same run recorded another way. During the run watch1 (docs/testing/steps/
//! work1.md, Claude Code 2.1.345, the service on its audit policy) pedigree-watch ran on the VM with the draft policy and logged
//! its decisions to traces/watch-watch1.log and its own trace to traces/watch-watch1.jsonl, while Sysmon recorded
//! traces/trace-watch1.jsonl. Both sources must give the same refusals.

use pedigree::{recorded_line, Engine, Event, Policy, Verdict};
use std::collections::BTreeSet;

fn draft() -> Policy {
    pedigree::recorded_policy(&std::fs::read_to_string("policy/claude-code-draft.toml").unwrap()).unwrap()
}

/// Pids the watcher reported as refused: DENY or ASK.
fn refused_by_watch() -> BTreeSet<u32> {
    std::fs::read_to_string("traces/watch-watch1.log")
        .unwrap()
        .lines()
        .filter_map(|l| l.strip_prefix("DENY").or_else(|| l.strip_prefix("ASK")))
        .filter_map(|l| l.trim_start().strip_prefix("pid")?.split_whitespace().next()?.parse().ok())
        .collect()
}

/// Pids a trace's replay through the draft (audit mode) would refuse.
fn refused_by_replay(trace: &str) -> BTreeSet<u32> {
    let mut engine = Engine::new(draft());
    let mut out = BTreeSet::new();
    for line in std::fs::read_to_string(trace).unwrap().lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let ev: Event = serde_json::from_str(&recorded_line(line)).unwrap();
        if let (Some(d), Event::Start(s)) = (engine.handle(&ev), &ev) {
            if matches!(d.verdict, Verdict::AuditDeny | Verdict::AuditAsk) {
                out.insert(s.pid);
            }
        }
    }
    out
}

#[test]
fn watch_mode_agrees_with_the_sysmon_recording() {
    // Two icacls calls that run-on-vm.ps1 runs as TimAsAdmin over WinRM (a root in the draft), and the
    // `git config core.hooksPath` that work1-live also refused.
    let watch = refused_by_watch();
    assert_eq!(watch, refused_by_replay("traces/trace-watch1.jsonl"), "watch (left) and the Sysmon replay (right) differ");
    assert_eq!(watch.len(), 3);
}

#[test]
fn watch_modes_own_trace_replays_to_the_same_decisions() {
    assert_eq!(refused_by_watch(), refused_by_replay("traces/watch-watch1.jsonl"));
}
