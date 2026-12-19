//! pedigree: a process-lineage policy engine for confining AI coding agents on Windows.
//!
//! The policy names the programs an agent may use and the parent-to-child map between them, with argument rules on
//! each program. The engine decides every process start in the agent's tree against it.

pub mod ask;
pub mod cmdline;
pub mod engine;
pub mod glob;
#[cfg(windows)]
pub mod os;
pub mod policy;
pub mod replay;

pub use engine::{AskKey, Decision, Engine, Event, Start, Verdict};
pub use policy::Policy;
pub use replay::{recorded_accounts, recorded_line, recorded_policy, Outcome, Replay};
