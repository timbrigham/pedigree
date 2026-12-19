//! Accounts by name (decisions D30): `agent_accounts` and `[ask] approver_accounts` are looked up on the machine that
//! loads the policy, and their SIDs join `agent_sids` and `approvers`.

use pedigree::{recorded_accounts, Policy};

const BASE: &str = r#"
profile = "accounts"
mode = "enforce"
agent_accounts = ["pedigree-agents"]

[ask]
approver_accounts = ["pedigree-approvers"]
"#;

fn lookup(name: &str) -> Result<Vec<String>, String> {
    match name {
        "pedigree-agents" => Ok(vec!["S-1-5-21-1-2-3-2001".into()]),
        "pedigree-approvers" => Ok(vec!["S-1-5-21-1-2-3-2002".into()]),
        _ => Err("no such user or group on this machine".into()),
    }
}

#[test]
fn names_become_this_machines_sids() {
    let mut p = Policy::from_toml(&BASE.replace("[ask]", "agent_sids = [\"S-1-5-21-1-2-3-1002\"]\n\n[ask]")).unwrap();
    assert_eq!(p.agent_sids, ["S-1-5-21-1-2-3-1002"], "nothing is resolved until the machine looks the names up");
    p.resolve_accounts(&lookup).unwrap();
    // A SID written directly still counts; the group's SID is added to it.
    assert_eq!(p.agent_sids, ["S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-2001"]);
    assert_eq!(p.ask.approvers, ["S-1-5-21-1-2-3-2002"]);
    // Resolving twice adds nothing twice.
    p.resolve_accounts(&lookup).unwrap();
    assert_eq!(p.agent_sids.len(), 2);
}

#[test]
fn a_missing_group_is_an_error_that_names_it() {
    let mut p = Policy::from_toml(&BASE.replace("pedigree-agents", "agents-typo")).unwrap();
    let e = p.resolve_accounts(&lookup).unwrap_err();
    assert!(e.contains("agent_accounts") && e.contains("agents-typo"), "{e}");
}

#[test]
fn shared_account_refuses_one_name_in_both_lists() {
    let both = BASE.replace("pedigree-approvers", "pedigree-agents").replace("[ask]", "[ask]\nshared_account = true");
    let e = Policy::from_toml(&both).unwrap_err();
    assert!(e.contains("both an approver account and in agent_accounts"), "{e}");
}

#[test]
fn recorded_traces_resolve_to_the_test_vms_accounts() {
    // The traces in this repository carry the test VM's SIDs: the agent user and its group, and the two humans.
    let vm = "S-1-5-21-3207950906-1600682374-168516707";
    assert_eq!(recorded_accounts("pedigree-agents").unwrap(), [format!("{vm}-1002"), format!("{vm}-1003")]);
    assert_eq!(recorded_accounts("Pedigree-Approvers").unwrap(), [format!("{vm}-1001"), format!("{vm}-1000")]);
    assert!(recorded_accounts("pedigree-agent").is_err());
}

#[test]
fn this_machine_resolves_a_group_every_windows_machine_has() {
    // Users is a built-in group: its SID is the same everywhere.
    assert_eq!(pedigree::os::account_sids("Users").unwrap(), ["S-1-5-32-545"]);
    assert!(pedigree::os::account_sids("pedigree-no-such-group-d30").is_err());
}
