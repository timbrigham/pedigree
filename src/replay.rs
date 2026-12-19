//! Replaying a recorded trace through the engine.
//!
//! A trace is recorded with nothing enforcing, so it holds processes that enforcement would have prevented: the
//! children of a start the engine denies. Live, those never exist. `Replay` reports them as `Outcome::Cascade`,
//! apart from the engine's own decisions, so each denial in a replay is a separate thing enforcement had to stop.

use crate::{Decision, Engine, Event, Verdict};
use std::collections::HashMap;

/// One line of a recorded trace, with the wrapper's install path from before the project was renamed (agentlock, until
/// 2026-12-16) mapped to today's, so old recordings replay against today's policy. The trace files themselves stay as
/// recorded (decisions D19). Only the wrapper is mapped: nothing else in a policy names the project's own files.
pub fn recorded_line(line: &str) -> String {
    line.replace(r"Program Files\\agentlock\\agentlock-run.exe", r"Program Files\\pedigree\\pedigree-run.exe")
        .replace(r"Program Files\agentlock\agentlock-run.exe", r"Program Files\pedigree\pedigree-run.exe")
        .replace("agentlock-run", "pedigree-run")
}

/// Account lookup for replaying recorded traces (decisions D30). Every trace in this repository was recorded on the
/// test VM (WINDEV2407EVAL), whose processes carry that machine's SIDs, so the policy's account names are resolved to
/// the accounts they stood for there, not on the machine doing the replay: `pedigree-agents` to the agent user (-1002)
/// and its group (-1003, called AgentClaude before D30), `pedigree-approvers` to the two human accounts, TimAsAdmin
/// (-1001) and User (-1000).
pub fn recorded_accounts(name: &str) -> Result<Vec<String>, String> {
    const VM: &str = "S-1-5-21-3207950906-1600682374-168516707";
    let rids: &[u32] = match name.to_ascii_lowercase().as_str() {
        "pedigree-agents" => &[1002, 1003],
        "pedigree-approvers" => &[1001, 1000],
        _ => return Err("not an account on the test VM the traces were recorded on".into()),
    };
    Ok(rids.iter().map(|r| format!("{VM}-{r}")).collect())
}

/// A policy loaded and its account names resolved with `recorded_accounts`, the SIDs the policy listed on the test VM
/// before D30. For traces recorded since, whose service resolved the groups to their own SIDs, this still decides the
/// same, because an agent's token carries both its user's SID and its group's.
pub fn recorded_policy(text: &str) -> Result<crate::Policy, String> {
    let mut p = crate::Policy::from_toml(text)?;
    p.resolve_accounts(&recorded_accounts)?;
    Ok(p)
}

pub struct Replay {
    pub engine: Engine,
    /// Processes that were denied, or that descend from one, each marked true if it was refused as an outsider (its
    /// parent outside every agent tree). Removed again when they exit.
    refused: HashMap<u32, bool>,
}

pub enum Outcome {
    /// The engine's decision on a start.
    Decided(Decision),
    /// A start whose parent was refused: enforcement would have prevented it. Not passed to the engine.
    Cascade { pid: u32, ppid: u32 },
}

impl Replay {
    pub fn new(engine: Engine) -> Self {
        Replay { engine, refused: HashMap::new() }
    }

    pub fn handle(&mut self, ev: &Event) -> Option<Outcome> {
        match ev {
            // The engine starts a new tree under a wrapper image whatever the wrapper's own verdict was, so a wrapper
            // refused as an outsider (the recording-phase WinRM host) does not cascade. A wrapper image refused inside
            // a tree (powershell starting powershell) does.
            Event::Start(s)
                if self.refused.get(&s.ppid).is_some_and(|&outsider| {
                    !(outsider && s.parent_image.as_deref().is_some_and(|pi| self.engine.is_wrapper(pi)))
                }) =>
            {
                self.refused.insert(s.pid, false);
                Some(Outcome::Cascade { pid: s.pid, ppid: s.ppid })
            }
            Event::Start(s) => {
                let d = self.engine.handle(ev)?;
                if matches!(d.verdict, Verdict::Deny | Verdict::AuditDeny | Verdict::Ask | Verdict::AuditAsk) {
                    self.refused.insert(s.pid, d.parent == "<untracked>");
                }
                Some(Outcome::Decided(d))
            }
            Event::Exit { pid } => {
                self.refused.remove(pid);
                self.engine.handle(ev).map(Outcome::Decided)
            }
        }
    }
}
