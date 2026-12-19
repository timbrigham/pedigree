//! The local override file (decisions D31): a user's own additions, layered on the shipped policy.

use pedigree::{Engine, Policy, Start, Verdict};

const BASE: &str = r#"
profile = "local"
mode = "enforce"
wrapper = ['C:\pedigree-run.exe']
roots = ["claude"]

[[program]]
id = "claude"
image = ['C:\claude.exe']
children = ["bash", { id = "git", args = { deny = [{ subcommand = "config", reason = "claude: git config" }], takes_value = ["-c"] } }]

[[program]]
id = "bash"
image = ['C:\bash.exe']
children = ["git"]

[[program]]
id = "shell"
image = ['C:\shell.exe']
children = [{ id = "*", args = { deny = [{ any = ["--evil"], reason = "shell: evil" }] } }]

[[program]]
id = "git"
image = ['C:\git.exe']
args = { takes_value = ["-c"], deny = [{ subcommand = "push", any = ["--force"], reason = "git: force push" }] }
"#;

fn engine(local: &str) -> Engine {
    let mut p = Policy::from_toml(BASE).unwrap();
    p.apply_local(local).unwrap();
    let mut e = Engine::new(p);
    start(&mut e, 1, 0, r"C:\pedigree-run.exe", "pedigree-run claude");
    start(&mut e, 2, 1, r"C:\claude.exe", "claude");
    start(&mut e, 3, 2, r"C:\bash.exe", "bash");
    e
}

fn start(e: &mut Engine, pid: u32, ppid: u32, image: &str, cmd: &str) -> (Verdict, String) {
    let parent = [(1, r"C:\pedigree-run.exe"), (2, r"C:\claude.exe"), (3, r"C:\bash.exe")]
        .iter()
        .find(|(p, _)| *p == ppid)
        .map(|(_, i)| i.to_string());
    let d = e.on_start(&Start {
        pid,
        ppid,
        image: image.into(),
        parent_image: parent,
        command_line: cmd.into(),
        sids: vec![],
        signer: None,
        truncated: false,
    });
    (d.verdict, d.reason)
}

#[test]
fn a_new_program_and_edge_are_allowed() {
    let mut e = engine(
        r#"
        [[program]]
        id = "python"
        image = ['C:\python.exe']

        [[allow]]
        parent = "bash"
        child = "python"
        "#,
    );
    assert_eq!(start(&mut e, 10, 3, r"C:\python.exe", "python build.py").0, Verdict::Allow);
    // Only the edge given: claude still may not start python.
    assert_eq!(start(&mut e, 11, 2, r"C:\python.exe", "python").0, Verdict::Deny);
}

#[test]
fn a_deny_on_a_program_reaches_every_place_its_rules_come_from() {
    let mut e = engine(
        r#"
        [[deny]]
        program = "git"
        rule = { subcommand = "clean", any = ["-fdx", "-x"], reason = "local: git clean -x" }
        "#,
    );
    // bash -> git takes git's own rules; claude -> git has an edge with its own rules, which replace git's.
    assert_eq!(start(&mut e, 10, 3, r"C:\git.exe", "git clean -fdx"), (Verdict::Deny, "local: git clean -x".into()));
    assert_eq!(start(&mut e, 11, 2, r"C:\git.exe", "git clean -fdx"), (Verdict::Deny, "local: git clean -x".into()));
    // The shipped rules still apply on both.
    assert_eq!(start(&mut e, 12, 3, r"C:\git.exe", "git push --force").0, Verdict::Deny);
    assert_eq!(start(&mut e, 13, 2, r"C:\git.exe", "git config core.hooksPath x").0, Verdict::Deny);
    assert_eq!(start(&mut e, 14, 3, r"C:\git.exe", "git clean -n").0, Verdict::Allow);
}

#[test]
fn a_star_edge_with_rules_gets_an_exact_edge_so_the_rule_stays_on_its_program() {
    let mut p = Policy::from_toml(BASE).unwrap();
    p.apply_local(
        r#"
        [[deny]]
        program = "git"
        rule = { subcommand = "clean", reason = "local: git clean" }
        "#,
    )
    .unwrap();
    let shell = p.program("shell").unwrap();
    let git = shell.children.iter().find(|c| c.id() == "git").expect("an exact edge for git");
    let rules = git.args().unwrap();
    assert!(rules.deny.iter().any(|r| r.reason.as_deref() == Some("shell: evil")), "the * edge's rules are kept");
    assert!(rules.deny.iter().any(|r| r.reason.as_deref() == Some("local: git clean")));
    let star = shell.children.iter().find(|c| c.id() == "*").unwrap().args().unwrap();
    assert_eq!(star.deny.len(), 1, "other programs started by shell are not touched");
}

#[test]
fn a_rule_on_one_edge_leaves_the_others() {
    let mut e = engine(
        r#"
        [[ask]]
        program = "git"
        parent = "bash"
        rule = { subcommand = "push", reason = "local: push from a script" }
        "#,
    );
    assert_eq!(start(&mut e, 10, 3, r"C:\git.exe", "git push origin main").0, Verdict::Ask);
    assert_eq!(start(&mut e, 11, 2, r"C:\git.exe", "git push origin main").0, Verdict::Allow);
    // The edge took git's own rules with it.
    assert_eq!(start(&mut e, 12, 3, r"C:\git.exe", "git push --force").0, Verdict::Deny);
}

#[test]
fn a_local_file_cannot_remove_or_redefine() {
    let mut p = Policy::from_toml(BASE).unwrap();
    let redefine = "[[program]]\nid = \"git\"\nimage = ['C:\\other\\git.exe']\n";
    assert!(p.apply_local(redefine).unwrap_err().contains("already declared"));
    // No key to remove a rule, change the mode, or add an entry point from outside the launcher.
    for key in ["mode = \"audit\"", "orphans = [\"bash\"]", "agent_accounts = [\"Users\"]", "[[remove]]\nprogram = \"git\""] {
        assert!(Policy::from_toml(BASE).unwrap().apply_local(key).is_err(), "{key}");
    }
    // A local edge with its own rules into a shipped program would skip rules a later release adds to it.
    let own_rules = "[[program]]\nid = \"tool\"\nimage = ['C:\\tool.exe']\nchildren = [{ id = \"git\", args = {} }]\n";
    assert!(Policy::from_toml(BASE).unwrap().apply_local(own_rules).unwrap_err().contains("own argument rules"));
    let plain_edge = "[[program]]\nid = \"tool\"\nimage = ['C:\\tool.exe']\nchildren = [\"git\"]\n";
    Policy::from_toml(BASE).unwrap().apply_local(plain_edge).unwrap();
    let unknown = "[[allow]]\nparent = \"bash\"\nchild = \"python\"\n";
    assert!(p.apply_local(unknown).unwrap_err().contains("undeclared program 'python'"));
    let unreached = "[[deny]]\nprogram = \"git\"\nparent = \"shell2\"\nrule = { any = [\"x\"] }\n";
    assert!(p.apply_local(unreached).is_err());
}

#[test]
fn the_service_finds_local_toml_beside_the_policy() {
    let dir = std::env::temp_dir().join(format!("pedigree-local-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let policy = dir.join("policy.toml");
    std::fs::write(&policy, BASE).unwrap();
    assert!(Policy::load_with_local(&policy).unwrap().1.is_none());
    std::fs::write(dir.join("local.toml"), "[[allow]]\nparent = \"claude\"\nchild = \"shell\"\n").unwrap();
    let (p, said) = Policy::load_with_local(&policy).unwrap();
    assert!(said.unwrap().contains("1 edges allowed"));
    assert!(p.program("claude").unwrap().children.iter().any(|c| c.id() == "shell"));
    std::fs::write(dir.join("local.toml"), "[[allow]]\nparent = \"claude\"\n").unwrap();
    assert!(Policy::load_with_local(&policy).is_err(), "a local file that does not load is an error, not ignored");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_live_test_file_applies_to_the_enforce_policy() {
    // docs/testing/local1.toml is what the live run local1-live installed beside the enforce policy.
    let mut p = pedigree::recorded_policy(&std::fs::read_to_string("policy/claude-code-enforce.toml").unwrap()).unwrap();
    let said = p.apply_local(&std::fs::read_to_string("docs/testing/local1.toml").unwrap()).unwrap();
    assert_eq!(said, "1 programs, 1 edges allowed, 1 deny rules, 0 ask rules added");
}
