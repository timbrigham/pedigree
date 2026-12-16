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
    /// Program ids that may start in scope with no tracked parent. Empty means such starts are denied.
    #[serde(default)]
    pub orphans: Vec<String>,
    /// Program ids any in-scope process may start, such as the console host Windows starts for console programs.
    #[serde(default)]
    pub anywhere: Vec<String>,
    #[serde(default, rename = "program")]
    pub programs: Vec<Program>,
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
        self.first.as_ref().map_or(true, |p| args.first().is_some_and(|a| matches(p, a, false)))
            && self.all.iter().all(has)
            && (self.any.is_empty() || self.any.iter().any(has))
    }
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
