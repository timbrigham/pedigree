//! The decision engine. It keeps its own map of the agent's process tree and decides each process start against the
//! policy's parent-to-child map and argument rules.
//!
//! It is a pure state machine: events in, decisions out. The source of events (a kernel callback driver, an ETW
//! recorder, or a recorded trace) is outside it.

use crate::cmdline;
use crate::glob::matches;
use crate::policy::{Mode, Policy};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A process about to start, as the process-creation callback reports it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Start {
    pub pid: u32,
    pub ppid: u32,
    /// Full image path of the new process.
    pub image: String,
    /// Image path of the parent, if known. Used when the parent is not in the engine's tree (the wrapper, or
    /// processes that started before the engine).
    #[serde(default)]
    pub parent_image: Option<String>,
    #[serde(default)]
    pub command_line: String,
    /// SIDs on the new process's token: user and groups.
    #[serde(default)]
    pub sids: Vec<String>,
    /// Common name of the image's valid Authenticode signer, if it has one.
    #[serde(default)]
    pub signer: Option<String>,
    /// The command line was longer than the driver passes on (16384 characters), so `command_line` is only its start.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "lowercase")]
pub enum Event {
    Start(Start),
    Exit { pid: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Not in an agent tree and not running as the agent: none of our business.
    OutOfScope,
    Allow,
    Deny,
    /// The policy would deny, but it is in audit mode.
    AuditDeny,
}

#[derive(Debug, Clone, Serialize)]
pub struct Decision {
    pub pid: u32,
    pub verdict: Verdict,
    /// The program id the new process matched, if any.
    pub program: Option<String>,
    /// The program id of the parent, or a marker such as `<wrapper>` or `<untracked>`.
    pub parent: String,
    pub reason: String,
}

impl Decision {
    /// Whether the launch goes ahead.
    pub fn permits(&self) -> bool {
        self.verdict != Verdict::Deny
    }
}

#[derive(Debug, Clone)]
struct Node {
    program: String,
}

pub struct Engine {
    policy: Policy,
    tree: HashMap<u32, Node>,
}

const WRAPPER: &str = "<wrapper>";
const UNTRACKED: &str = "<untracked>";

impl Engine {
    pub fn new(policy: Policy) -> Self {
        Engine { policy, tree: HashMap::new() }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Number of processes currently tracked as part of an agent tree.
    pub fn tracked(&self) -> usize {
        self.tree.len()
    }

    pub fn handle(&mut self, ev: &Event) -> Option<Decision> {
        match ev {
            Event::Start(s) => Some(self.on_start(s)),
            Event::Exit { pid } => {
                self.tree.remove(pid);
                None
            }
        }
    }

    /// Whether `image` is one of the policy's wrapper images, whose children start new agent trees.
    pub fn is_wrapper(&self, image: &str) -> bool {
        self.policy.wrapper.iter().any(|w| matches(w, image, true))
    }

    pub fn on_start(&mut self, s: &Start) -> Decision {
        // A new process with a reused PID replaces whatever we had.
        self.tree.remove(&s.pid);

        // A parent tracked under a declared program speaks for itself. A parent that is untracked, or tracked only as
        // an unknown program (audit mode), is the wrapper if its image matches.
        let parent_tracked = self.tree.get(&s.ppid).map(|n| n.program.clone());
        let parent_declared = parent_tracked.as_deref().is_some_and(|p| self.policy.program(p).is_some());
        let from_wrapper = !parent_declared && s.parent_image.as_deref().is_some_and(|pi| self.is_wrapper(pi));
        let parent_tracked = if from_wrapper { None } else { parent_tracked };
        let as_agent = s.sids.iter().any(|sid| self.policy.agent_sids.iter().any(|a| a.eq_ignore_ascii_case(sid)));

        let parent = match (&parent_tracked, from_wrapper) {
            (Some(p), _) => p.clone(),
            (None, true) => WRAPPER.to_string(),
            (None, false) => UNTRACKED.to_string(),
        };

        // Scope: lineage (a tracked parent or the wrapper) OR identity (the agent account). Either one is enough.
        if parent_tracked.is_none() && !from_wrapper && !as_agent {
            return Decision { pid: s.pid, verdict: Verdict::OutOfScope, program: None, parent, reason: String::new() };
        }

        // The first program whose image matches and whose signer, if it names one, signed this image. A path match
        // with the wrong signer is remembered: it explains the refusal better than "not declared".
        let mut wrong_signer = None;
        let program = self
            .policy
            .programs
            .iter()
            .filter(|p| p.image.iter().any(|g| matches(g, &s.image, true)))
            .find(|p| {
                let ok = p.signer.is_empty()
                    || s.signer.as_deref().is_some_and(|got| p.signer.iter().any(|want| want.eq_ignore_ascii_case(got)));
                if !ok && wrong_signer.is_none() {
                    let got = s.signer.as_deref().map_or("unsigned".to_string(), |g| format!("signed by {g}"));
                    wrong_signer = Some(format!(
                        "'{}' is in {}'s place but {got}, not by {}",
                        s.image,
                        p.id,
                        p.signer.join(" or ")
                    ));
                }
                ok
            })
            .map(|p| p.id.clone());

        let result = match (&program, wrong_signer) {
            (None, Some(why)) => Err(why),
            // Argument rules cannot be checked on part of a command line: a deny token after the cut would be unseen.
            _ if s.truncated => Err(format!("command line too long to check ({} characters received)", s.command_line.chars().count())),
            _ => self.check(s, &parent, program.as_deref()),
        };
        let (verdict, reason) = match result {
            Ok(why) => (Verdict::Allow, why),
            Err(why) if self.policy.mode == Mode::Audit => (Verdict::AuditDeny, why),
            Err(why) => (Verdict::Deny, why),
        };

        if verdict != Verdict::Deny {
            // Track it even when unmatched in audit mode, so its own children are seen as in scope.
            let id = program.clone().unwrap_or_else(|| format!("<unknown:{}>", s.image));
            self.tree.insert(s.pid, Node { program: id });
        }
        Decision { pid: s.pid, verdict, program, parent, reason }
    }

    fn check(&self, s: &Start, parent: &str, program: Option<&str>) -> Result<String, String> {
        let Some(child) = program else {
            return Err(format!("'{}' is not a declared program", s.image));
        };

        // The edge: may this parent start this child? An exact entry wins over "*", so its argument rules apply.
        let anywhere = self.policy.anywhere.iter().any(|a| a == child);
        let edge = match parent {
            // An untracked wrapper starts only the roots, but its own edge rules still apply when the policy declares
            // it as a program: otherwise the wrapper's refusal of bypass options would hold only when it is tracked.
            WRAPPER => self.policy.roots.iter().any(|r| r == child || r == "*").then(|| {
                let image = s.parent_image.as_deref().unwrap_or_default();
                self.policy
                    .programs
                    .iter()
                    .filter(|p| p.image.iter().any(|g| matches(g, image, true)))
                    .find_map(|p| p.children.iter().find(|c| c.id() == child))
                    .and_then(|c| c.args())
            }),
            UNTRACKED => self.policy.orphans.iter().any(|r| r == child || r == "*").then_some(None),
            p => self.policy.program(p).and_then(|pp| {
                let exact = pp.children.iter().find(|c| c.id() == child);
                let any = pp.children.iter().find(|c| c.id() == "*");
                exact.or(any).map(|c| c.args())
            }),
        };
        let edge_args = match edge {
            Some(a) => a,
            None if anywhere && parent != UNTRACKED => None,
            None => return Err(format!("{parent} may not start {child}")),
        };

        // The arguments: the edge's own rules if it has them, otherwise the program's.
        let rules = edge_args.unwrap_or(&self.policy.program(child).expect("matched program exists").args);
        let argv = cmdline::split(&s.command_line);
        let args = argv.get(1..).unwrap_or(&[]);
        if let Some(r) = rules.deny.iter().find(|r| r.matches(rules, args)) {
            return Err(r.reason.clone().unwrap_or_else(|| format!("{child}: arguments match a deny rule")));
        }
        if !rules.allow.is_empty() && !rules.allow.iter().any(|r| r.matches(rules, args)) {
            return Err(format!("{child}: arguments match no allow rule"));
        }
        Ok(format!("{parent} -> {child}"))
    }
}
