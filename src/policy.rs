//! The policy file: which programs exist, which may start which (the parent-to-child map), and argument rules.

use serde::Deserialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Deny decisions are returned as denials.
    #[default]
    Enforce,
    /// Deny decisions are reported but the launch is allowed.
    Audit,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub profile: String,
    #[serde(default)]
    pub mode: Mode,
    /// Image paths of the launcher (the wrapper). A process it starts is the root of an agent tree.
    #[serde(default)]
    pub wrapper: Vec<String>,
    /// Program ids the wrapper may start.
    #[serde(default)]
    pub roots: Vec<String>,
    /// SIDs (user or group) of the agent account. A process running under one of these is in scope even when no
    /// tracked parent started it, e.g. a scheduled task or service started as the agent.
    #[serde(default)]
    pub agent_sids: Vec<String>,
    /// Names of local users or groups whose processes are the agent's, such as `pedigree-agents` (decisions D30). Each
    /// machine looks them up when the service loads the policy (`resolve_accounts`) and adds their SIDs to `agent_sids`, so
    /// one policy file works on any machine that has the group.
    #[serde(default)]
    pub agent_accounts: Vec<String>,
    /// Program ids that may start in scope with no tracked parent. Empty means such starts are denied.
    #[serde(default)]
    pub orphans: Vec<String>,
    /// Program ids any in-scope process may start, such as the console host Windows starts for console programs.
    #[serde(default)]
    pub anywhere: Vec<String>,
    #[serde(default, rename = "program")]
    pub programs: Vec<Program>,
    /// How a start that an `ask` rule matched is put to a human (D24). Read by the service, not the engine.
    #[serde(default)]
    pub ask: AskSettings,
}

/// The `[ask]` section: who may approve a start an `ask` rule matched, and how. Set centrally, in the policy file,
/// which only administrators can write; the tray app that shows the prompt cannot change any of it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskSettings {
    /// SIDs (user or group) whose tray app may answer. Empty means no one can approve, so every ask is a refusal.
    #[serde(default)]
    pub approvers: Vec<String>,
    /// Names of local users or groups whose tray app may answer, such as `pedigree-approvers` (decisions D30). Looked
    /// up like `agent_accounts`, and their SIDs added to `approvers`.
    #[serde(default)]
    pub approver_accounts: Vec<String>,
    /// Longest window an approval may cover, in minutes. 0 means only "allow once" is offered.
    #[serde(default)]
    pub max_window_minutes: u32,
    /// How long the tray prompt stays on screen and can be answered, in seconds. When it lapses the prompt closes and
    /// the start stays refused.
    #[serde(default = "default_prompt_seconds")]
    pub prompt_seconds: u32,
    /// Most prompts waiting at once. Beyond this, a new ask is refused without a prompt, so the agent cannot bury
    /// the human in prompts.
    #[serde(default = "default_max_pending")]
    pub max_pending: u32,
    /// File the service appends every prompt and answer to.
    #[serde(default)]
    pub audit_log: Option<String>,
    /// The agent runs under the approver's own account (decisions D26). Approvals are then told apart by elevation,
    /// not by account: the pipe admits only clients at High integrity or above, the service checks the same on every
    /// request, and it answers no request unless UAC is on, always notifies and uses the secure desktop (checked at
    /// start and before each request).
    /// Identity scope is lost: `agent_sids` must not name an approver.
    #[serde(default)]
    pub shared_account: bool,
    /// Ed25519 public keys, 64 hex digits each, whose signature an answer must carry (decisions D27). Empty means
    /// answers are not signed, and only the checks on the client's account (and elevation) apply.
    #[serde(default)]
    pub signers: Vec<String>,
}

fn default_prompt_seconds() -> u32 {
    120
}

fn default_max_pending() -> u32 {
    3
}

impl Default for AskSettings {
    fn default() -> Self {
        AskSettings {
            approvers: Vec::new(),
            approver_accounts: Vec::new(),
            max_window_minutes: 0,
            prompt_seconds: default_prompt_seconds(),
            max_pending: default_max_pending(),
            audit_log: None,
            shared_account: false,
            signers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub id: String,
    /// Image path globs. `*` stays within one folder, `**` crosses folders, `%VAR%` is expanded at load.
    pub image: Vec<String>,
    /// Authenticode signers (the certificate's common name), any one of which must have signed the image. Empty means
    /// the path alone decides. Needed wherever the agent can write to the image's folder.
    #[serde(default)]
    pub signer: Vec<String>,
    /// Program ids this program may start: the edges of the parent-to-child map. `"*"` means any declared program.
    /// Undeclared programs never match. An entry may carry its own argument rules for that edge.
    #[serde(default)]
    pub children: Vec<Child>,
    #[serde(default)]
    pub args: ArgRules,
}

/// One edge of the parent-to-child map: `"git"`, or `{ id = "powershell", args = { ... } }`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Child {
    Id(String),
    Edge {
        id: String,
        /// Argument rules for this edge only. When given, they replace the child program's own rules: the same
        /// program can be allowed one command line from one parent and refused it from another.
        #[serde(default)]
        args: Option<ArgRules>,
    },
}

impl Child {
    pub fn id(&self) -> &str {
        match self {
            Child::Id(s) => s,
            Child::Edge { id, .. } => id,
        }
    }

    pub fn args(&self) -> Option<&ArgRules> {
        match self {
            Child::Id(_) => None,
            Child::Edge { args, .. } => args.as_ref(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgRules {
    /// Checked first. A matching rule denies the launch.
    #[serde(default)]
    pub deny: Vec<ArgRule>,
    /// Checked after `deny`. A matching rule puts the launch to a human (D24): refused now, allowed when retried
    /// after an approval.
    #[serde(default)]
    pub ask: Vec<ArgRule>,
    /// If any are given, the launch must match at least one.
    #[serde(default)]
    pub allow: Vec<ArgRule>,
    /// Options that come before the subcommand and consume the next token (git's -C, -c, --git-dir). Used to find
    /// the subcommand: the first token that is not an option and not such an option's value.
    #[serde(default)]
    pub takes_value: Vec<String>,
}

impl ArgRules {
    /// Index of the subcommand token in `args`, if any.
    pub fn subcommand_index(&self, args: &[String]) -> Option<usize> {
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if self.takes_value.iter().any(|t| t.eq_ignore_ascii_case(a)) {
                i += 2;
            } else if a.starts_with('-') {
                i += 1;
            } else {
                return Some(i);
            }
        }
        None
    }
}

/// Matches the arguments after the program name. Patterns are case-insensitive globs over single tokens.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgRule {
    /// Every pattern must match some token.
    #[serde(default)]
    pub all: Vec<String>,
    /// If given, at least one pattern must match some token.
    #[serde(default)]
    pub any: Vec<String>,
    /// If given, the first argument must match this pattern.
    #[serde(default)]
    pub first: Option<String>,
    /// If given, the subcommand (see `ArgRules::takes_value`) must match this pattern, and `all`/`any` look only at
    /// the subcommand and the tokens after it.
    #[serde(default)]
    pub subcommand: Option<String>,
    /// If given, the subcommand must be exactly one of these names: case-sensitive, no wildcards. An allowed list of
    /// git's own commands refuses aliases, because git looks up its commands case-sensitively and never lets an alias
    /// take a command's name, while its alias lookup ignores case. `all`/`any` then look only from the subcommand on.
    #[serde(default)]
    pub commands: Vec<String>,
    /// If given, the rule matches only when the command uses an option outside this list: a token starting with `-`
    /// (before a bare `--`) that matches none of these patterns. Case is kept, since `-d` and `-D` differ. In an
    /// `ask` rule it asks about any option nobody listed; in a `deny` rule it refuses one.
    #[serde(default)]
    pub options: Vec<String>,
    /// If given, only tokens before the first one matching any of these patterns are examined. Use it to stop at the
    /// point where a program's own options end and a payload begins (PowerShell's -Command).
    #[serde(default)]
    pub until: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

impl ArgRule {
    pub fn matches(&self, rules: &ArgRules, args: &[String]) -> bool {
        use crate::glob::matches;
        let args = if self.subcommand.is_none() && self.commands.is_empty() {
            args
        } else {
            match rules.subcommand_index(args) {
                Some(i)
                    if self.subcommand.as_ref().map_or(true, |p| matches(p, &args[i], false))
                        && (self.commands.is_empty() || self.commands.iter().any(|c| *c == args[i])) =>
                {
                    &args[i..]
                }
                _ => return false,
            }
        };
        let end = args
            .iter()
            .position(|a| self.until.iter().any(|u| matches(u, a, false)))
            .unwrap_or(args.len());
        let args = &args[..end];
        let has = |p: &String| args.iter().any(|a| matches(p, a, false));
        let unlisted_option = || {
            args.iter()
                .take_while(|a| a.as_str() != "--")
                .filter(|a| a.starts_with('-') && a.len() > 1)
                .any(|a| !self.options.iter().any(|o| crate::glob::matches_case(o, a)))
        };
        self.first.as_ref().map_or(true, |p| args.first().is_some_and(|a| matches(p, a, false)))
            && self.all.iter().all(has)
            && (self.any.is_empty() || self.any.iter().any(has))
            && (self.options.is_empty() || unlisted_option())
    }
}

/// The local override file's name: it sits beside the policy it adds to (decisions D31).
pub const LOCAL_FILE: &str = "local.toml";

/// A local override file (decisions D31): additions only.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Local {
    /// New programs. An id the policy already declares is an error.
    #[serde(default, rename = "program")]
    programs: Vec<Program>,
    /// New edges: `parent` may start `child`, under the child's own argument rules.
    #[serde(default)]
    allow: Vec<LocalEdge>,
    /// New refusals.
    #[serde(default)]
    deny: Vec<LocalRule>,
    /// New prompts to a human.
    #[serde(default)]
    ask: Vec<LocalRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalEdge {
    parent: String,
    child: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRule {
    /// The program whose start the rule judges.
    program: String,
    /// If given, the rule applies only when this program starts it.
    #[serde(default)]
    parent: Option<String>,
    /// The argument rule, in the policy's own form: `{ subcommand = "clean", any = ["-x"], reason = "..." }`.
    rule: ArgRule,
}

impl Policy {
    pub fn from_toml(text: &str) -> Result<Policy, String> {
        let mut p: Policy = toml::from_str(text).map_err(|e| e.to_string())?;
        p.expand_env();
        p.validate()?;
        Ok(p)
    }

    pub fn load(path: &std::path::Path) -> Result<Policy, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_toml(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Load a policy and, if a file named `local.toml` sits beside it, apply that file's additions (decisions D31).
    /// Returns what the local file added, for the log, or None when there is no local file.
    pub fn load_with_local(path: &std::path::Path) -> Result<(Policy, Option<String>), String> {
        let mut policy = Self::load(path)?;
        let local = path.with_file_name(LOCAL_FILE);
        if !local.exists() {
            return Ok((policy, None));
        }
        let text = std::fs::read_to_string(&local).map_err(|e| format!("{}: {e}", local.display()))?;
        let added = policy.apply_local(&text).map_err(|e| format!("{}: {e}", local.display()))?;
        Ok((policy, Some(format!("{}: {added}", local.display()))))
    }

    /// Add a local file's programs, edges and rules to this policy (decisions D31). A local file only adds: it cannot
    /// redefine a shipped program, remove a rule, or let anything start from outside the launcher. Its `[[allow]]` edges
    /// do loosen, by design, and can put back an edge a later release removed. Returns a summary of what was added.
    pub fn apply_local(&mut self, text: &str) -> Result<String, String> {
        let local: Local = toml::from_str(text).map_err(|e| e.to_string())?;
        let (np, ne, nd, na) = (local.programs.len(), local.allow.len(), local.deny.len(), local.ask.len());
        for mut p in local.programs {
            if self.program(&p.id).is_some() {
                return Err(format!("program '{}' is already declared by the policy; a local file may only add programs", p.id));
            }
            for s in p.image.iter_mut() {
                *s = expand(s);
            }
            // An edge's own rules replace the child's, so a local edge with rules into a shipped program would skip
            // every rule a later release adds to that program. Local edges take the child's rules.
            if let Some(c) = p.children.iter().find(|c| c.args().is_some()) {
                return Err(format!(
                    "program '{}': the edge to '{}' has its own argument rules; in a local file an edge takes the child's rules, so add [[deny]] or [[ask]] entries instead",
                    p.id,
                    c.id()
                ));
            }
            self.programs.push(p);
        }
        for e in &local.allow {
            self.declared(&e.child, "[[allow]] child")?;
            let parent = self.program_mut(&e.parent, "[[allow]] parent")?;
            if !parent.children.iter().any(|c| c.id() == e.child || c.id() == "*") {
                parent.children.push(Child::Id(e.child.clone()));
            }
        }
        for (rules, ask) in [(&local.deny, false), (&local.ask, true)] {
            for r in rules {
                self.add_rule(r, ask)?;
            }
        }
        self.validate()?;
        Ok(format!("{np} programs, {ne} edges allowed, {nd} deny rules, {na} ask rules added"))
    }

    fn declared(&self, id: &str, what: &str) -> Result<(), String> {
        self.program(id).map(|_| ()).ok_or_else(|| format!("{what} names undeclared program '{id}'"))
    }

    fn program_mut(&mut self, id: &str, what: &str) -> Result<&mut Program, String> {
        self.programs.iter_mut().find(|p| p.id == id).ok_or_else(|| format!("{what} names undeclared program '{id}'"))
    }

    /// Add a local deny or ask rule wherever the engine could take `program`'s argument rules from: with `parent`, that
    /// one edge; without, the program's own rules and every edge into it that carries its own, since an edge's rules
    /// replace the program's (engine: "the edge's own rules if it has them"). A parent's `"*"` edge with rules gets an
    /// exact edge for this program, copied from the `"*"` rules, so the new rule applies to this program alone.
    fn add_rule(&mut self, r: &LocalRule, ask: bool) -> Result<(), String> {
        let push = |rules: &mut ArgRules| if ask { rules.ask.push(r.rule.clone()) } else { rules.deny.push(r.rule.clone()) };
        let own = self.program_mut(&r.program, "rule program")?.args.clone();
        let parents: Vec<String> = match &r.parent {
            Some(p) => {
                self.declared(p, "rule parent")?;
                vec![p.clone()]
            }
            None => {
                push(&mut self.program_mut(&r.program, "rule program")?.args);
                self.programs.iter().map(|p| p.id.clone()).collect()
            }
        };
        let mut reached = r.parent.is_none();
        for pid in parents {
            let parent = self.program_mut(&pid, "rule parent")?;
            let exact = parent.children.iter().position(|c| c.id() == r.program);
            let star = parent.children.iter().position(|c| c.id() == "*");
            match (exact, star) {
                (Some(i), _) => {
                    reached = true;
                    match &mut parent.children[i] {
                        Child::Edge { args: Some(a), .. } => push(a),
                        // A plain edge takes the program's rules: already updated when no parent was given.
                        c if r.parent.is_some() => {
                            let mut a = own.clone();
                            push(&mut a);
                            *c = Child::Edge { id: r.program.clone(), args: Some(a) };
                        }
                        _ => {}
                    }
                }
                (None, Some(i)) => {
                    reached = true;
                    let star_args = parent.children[i].args().cloned();
                    if star_args.is_some() || r.parent.is_some() {
                        let mut a = star_args.unwrap_or_else(|| own.clone());
                        push(&mut a);
                        parent.children.push(Child::Edge { id: r.program.clone(), args: Some(a) });
                    }
                }
                (None, None) => {}
            }
        }
        if !reached {
            return Err(format!("'{}' does not start '{}': nothing to add a rule to", r.parent.as_deref().unwrap_or_default(), r.program));
        }
        Ok(())
    }

    /// Turn `agent_accounts` and `[ask] approver_accounts` into SIDs with `lookup` and add them to `agent_sids` and
    /// `approvers` (decisions D30). The service and pedigree-watch look names up on their own machine
    /// (`os::account_sids`); replays of recorded traces use the recording machine's accounts
    /// (`replay::recorded_accounts`). A name the lookup cannot find is an error, not an empty list: a missing group
    /// would otherwise leave nobody covered without a word.
    pub fn resolve_accounts(&mut self, lookup: &dyn Fn(&str) -> Result<Vec<String>, String>) -> Result<(), String> {
        fn add(names: &[String], to: &mut Vec<String>, lookup: &dyn Fn(&str) -> Result<Vec<String>, String>, key: &str) -> Result<(), String> {
            for name in names {
                for sid in lookup(name).map_err(|e| format!("{key}: {name:?}: {e}"))? {
                    if !to.iter().any(|s| s.eq_ignore_ascii_case(&sid)) {
                        to.push(sid);
                    }
                }
            }
            Ok(())
        }
        add(&self.agent_accounts.clone(), &mut self.agent_sids, lookup, "agent_accounts")?;
        add(&self.ask.approver_accounts.clone(), &mut self.ask.approvers, lookup, "[ask] approver_accounts")?;
        self.validate()
    }

    pub fn program(&self, id: &str) -> Option<&Program> {
        self.programs.iter().find(|p| p.id == id)
    }

    fn expand_env(&mut self) {
        for s in self.wrapper.iter_mut().chain(self.programs.iter_mut().flat_map(|p| p.image.iter_mut())) {
            *s = expand(s);
        }
    }

    fn validate(&self) -> Result<(), String> {
        let mut ids = HashSet::new();
        for p in &self.programs {
            if !ids.insert(p.id.as_str()) {
                return Err(format!("program id '{}' is declared twice", p.id));
            }
            if p.image.is_empty() {
                return Err(format!("program '{}' has no image path", p.id));
            }
        }
        let check = |id: &String, what: &str| {
            if id == "*" || ids.contains(id.as_str()) {
                Ok(())
            } else {
                Err(format!("{what} names undeclared program '{id}'"))
            }
        };
        for p in &self.programs {
            for c in &p.children {
                check(&c.id().to_string(), &format!("program '{}' children", p.id))?;
            }
        }
        for r in &self.roots {
            check(r, "roots")?;
        }
        for a in &self.anywhere {
            check(a, "anywhere")?;
        }
        for o in &self.orphans {
            check(o, "orphans")?;
        }
        for k in &self.ask.signers {
            if k.len() != 64 || !k.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("[ask] signers: {k:?} is not an Ed25519 public key in 64 hex digits"));
            }
        }
        if self.ask.shared_account {
            if self.ask.approvers.is_empty() && self.ask.approver_accounts.is_empty() {
                return Err("[ask] shared_account needs approvers".into());
            }
            if let Some(n) = self.agent_accounts.iter().find(|n| self.ask.approver_accounts.iter().any(|a| a.eq_ignore_ascii_case(n))) {
                return Err(format!("[ask] shared_account: {n} is both an approver account and in agent_accounts"));
            }
            // An approver's SID in agent_sids would put the human's own programs in scope, and refuse their pipe.
            if let Some(s) = self.agent_sids.iter().find(|s| self.ask.approvers.iter().any(|a| a.eq_ignore_ascii_case(s))) {
                return Err(format!("[ask] shared_account: {s} is both an approver and in agent_sids"));
            }
        }
        Ok(())
    }
}

/// Expand `%NAME%` from the environment. Unset names are left as written.
fn expand(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('%') {
            Some(b) => {
                let name = &after[..b];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[b + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}
