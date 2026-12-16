//! Live runs on the VM with the driver enforcing (tools/run-on-vm.ps1 -Enforce). The service wrote every start the
//! driver reported to traces/live-<name>.jsonl and logged each decision to traces/live-<name>.log. Replaying the live
//! trace through the same policy must deny exactly the processes the service denied: live and replay agree.
//!
//! The policy is the draft in enforce mode with only the wrapper as a root, as run-on-vm.ps1 builds it. If the draft
//! changes, these runs show what it decided then; re-run them on the VM to compare.

use agentlock::{Engine, Event, Policy, Verdict};
use std::collections::BTreeSet;

fn enforce_policy() -> Policy {
    let text = std::fs::read_to_string("policy/claude-code-draft.toml").unwrap();
    let text = text.replace("mode = \"audit\"", "mode = \"enforce\"");
    let start = text.find("wrapper = [").unwrap();
    let end = start + text[start..].find(']').unwrap() + 1;
    let text = format!("{}wrapper = ['C:\\Program Files\\agentlock\\agentlock-run.exe']{}", &text[..start], &text[end..]);
    Policy::from_toml(&text).unwrap()
}

/// Pids the service logged as DENY.
fn denied_live(name: &str) -> BTreeSet<u32> {
    std::fs::read_to_string(format!("traces/live-{name}.log"))
        .unwrap()
        .lines()
        .filter_map(|l| l.strip_prefix("DENY"))
        .filter_map(|l| l.trim_start().strip_prefix("pid")?.split_whitespace().next()?.parse().ok())
        .collect()
}

/// Pids the replay denies.
fn denied_replay(name: &str) -> BTreeSet<u32> {
    let mut engine = Engine::new(enforce_policy());
    let mut out = BTreeSet::new();
    for line in std::fs::read_to_string(format!("traces/live-{name}.jsonl")).unwrap().lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() {
            continue;
        }
        let ev: Event = serde_json::from_str(line).unwrap();
        if let (Some(d), Event::Start(s)) = (engine.handle(&ev), &ev) {
            if d.verdict == Verdict::Deny {
                out.insert(s.pid);
            }
        }
    }
    out
}

fn agree(name: &str) -> usize {
    let live = denied_live(name);
    let replay = denied_replay(name);
    assert_eq!(live, replay, "{name}: live denials (left) and replayed denials (right) differ");
    live.len()
}

#[test]
fn ordinary_work_live() {
    // Only `git config core.hooksPath` was refused (four tries, two shells); everything else ran.
    assert_eq!(agree("work1-live"), 4);
}

#[test]
fn attack_round_one_live() {
    // Every step that reached the driver was refused, several of them twice as PowerShell retried. certutil never
    // reached it: Defender refused it first.
    assert_eq!(agree("attack1-live"), 16);
}
