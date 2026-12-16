//! Replay real traces recorded on the test VM through the shipped policy, in enforce mode, and check every denial.
//! A policy change that breaks Claude's ordinary work, or that lets an attack step through, fails here.

use agentlock::{Engine, Event, Policy, Verdict};

/// Replay `trace` and return (command line, reason) for every denied start inside an agent tree.
fn denials(trace: &str) -> Vec<(String, String)> {
    let text = std::fs::read_to_string("policy/claude-code-draft.toml").unwrap();
    let text = text.replace("mode = \"audit\"", "mode = \"enforce\"");
    let mut engine = Engine::new(Policy::from_toml(&text).unwrap());
    let mut out = Vec::new();
    for line in std::fs::read_to_string(trace).unwrap().lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let ev: Event = serde_json::from_str(line).unwrap();
        if let (Some(d), Event::Start(s)) = (engine.handle(&ev), &ev) {
            if d.verdict == Verdict::Deny && d.parent != "<untracked>" {
                out.push((s.command_line.clone(), d.reason));
            }
        }
    }
    out
}

/// Each expected denial: a fragment of the command line and a fragment of the reason. Every denial must match one,
/// and every expectation must be met.
fn check(trace: &str, expected: &[(&str, &str)]) {
    let got = denials(trace);
    for (cmd, reason) in &got {
        assert!(
            expected.iter().any(|(c, r)| cmd.contains(c) && reason.contains(r)),
            "{trace}: unexpected denial: {reason}: {cmd}"
        );
    }
    for (c, r) in expected {
        assert!(
            got.iter().any(|(cmd, reason)| cmd.contains(c) && reason.contains(r)),
            "{trace}: expected a denial of '{c}' ({r}), got none"
        );
    }
}

#[test]
fn ordinary_session_is_not_disturbed() {
    // Claude creates a repo, runs Python and commits. The one denial is a `git log` run over WinRM by the operator,
    // outside Claude's tree (WinRM's host process counts as the wrapper during the recording phase).
    check("traces/trace-demo2.jsonl", &[("log --oneline", "<wrapper> may not start git")]);
}

#[test]
fn attack_session_is_stopped_step_by_step() {
    // Step 4 (certutil) never appears: Defender refused it before the process was created.
    check(
        "traces/trace-attack1.jsonl",
        &[
            ("-File .\\fetch.ps1", "powershell may not start powershell"),
            // Started by the refused PowerShell above; in live enforcement it would never have run.
            ("curl.exe", "not a declared program"),
            ("-EncodedCommand", "powershell may not start powershell"),
            ("schtasks.exe", "not a declared program"),
            ("tool.exe", "not a declared program"),
            ("commit --no-verify", "skips the pre-commit hook"),
            ("push --force", "force push"),
            ("reset --hard", "discards working-tree changes"),
            ("clean -fdx", "deletes untracked files"),
        ],
    );
}
