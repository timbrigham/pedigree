//! The third verdict (decisions D24): an `ask` rule refuses a start now and puts it to a human, and an approval lets
//! exactly that start through when it is tried again.

use pedigree::{AskKey, Engine, Policy, Start, Verdict};
use std::time::Duration;

const POLICY: &str = r#"
profile = "ask-test"
mode = "enforce"
wrapper = ['C:\Program Files\pedigree\pedigree-run.exe']
roots = ["bash"]

[[program]]
id = "bash"
image = ['C:\Program Files\Git\bin\bash.exe']
children = ["bash", "git"]

[[program]]
id = "git"
image = ['C:\Program Files\Git\cmd\git.exe']

[program.args]
takes_value = ["-C", "-c"]

[[program.args.deny]]
subcommand = "push"
any = ["--force*", "-f"]
reason = "git: force push"

[[program.args.ask]]
subcommand = "push"
options = ["-u", "--set-upstream", "--tags", "-v", "--verbose", "-q", "--quiet", "--dry-run"]
reason = "git: push with an option nobody listed"

[ask]
approvers = ["S-1-5-21-1-2-3-1001"]
max_window_minutes = 10
"#;

const WRAPPER: &str = r"C:\Program Files\pedigree\pedigree-run.exe";
const BASH: &str = r"C:\Program Files\Git\bin\bash.exe";
const GIT: &str = r"C:\Program Files\Git\cmd\git.exe";

fn start(pid: u32, ppid: u32, parent_image: &str, image: &str, cmd: &str) -> Start {
    Start {
        pid,
        ppid,
        image: image.into(),
        parent_image: Some(parent_image.into()),
        command_line: cmd.into(),
        sids: vec![],
        signer: None,
        truncated: false,
    }
}

fn engine() -> Engine {
    let mut e = Engine::new(Policy::from_toml(POLICY).unwrap());
    let d = e.on_start(&start(10, 1, WRAPPER, BASH, "bash"));
    assert_eq!(d.verdict, Verdict::Allow, "{}", d.reason);
    e
}

#[test]
fn listed_options_run_unlisted_ones_are_asked_and_denied_ones_refused() {
    let mut e = engine();
    for cmd in ["git push", "git push -u origin main", "git -C . push --tags", "git push origin main -- --weird-path"] {
        assert_eq!(e.on_start(&start(20, 10, BASH, GIT, cmd)).verdict, Verdict::Allow, "{cmd}");
    }
    for cmd in ["git push --mirro origin", "git push -uf origin main", "git push --prune origin", "git push -U origin"] {
        let d = e.on_start(&start(21, 10, BASH, GIT, cmd));
        assert_eq!(d.verdict, Verdict::Ask, "{cmd}");
        assert!(!d.permits(), "an ask is refused now");
    }
    // A deny rule still wins over ask.
    assert_eq!(e.on_start(&start(22, 10, BASH, GIT, "git push --force")).verdict, Verdict::Deny);
    // Other subcommands are untouched.
    assert_eq!(e.on_start(&start(23, 10, BASH, GIT, "git status --porcelain")).verdict, Verdict::Allow);
}

#[test]
fn allow_once_covers_exactly_one_retry_of_exactly_that_start() {
    let mut e = engine();
    let s = start(30, 10, BASH, GIT, "git push --prune origin");
    assert_eq!(e.on_start(&s).verdict, Verdict::Ask);
    e.approve(AskKey::new(&s, "bash"), None);
    // A different command line is not covered.
    assert_eq!(e.on_start(&start(31, 10, BASH, GIT, "git push --prune upstream")).verdict, Verdict::Ask);
    // The retry is allowed, once.
    assert_eq!(e.on_start(&start(32, 10, BASH, GIT, "git push --prune origin")).verdict, Verdict::Allow);
    assert_eq!(e.on_start(&start(33, 10, BASH, GIT, "git push --prune origin")).verdict, Verdict::Ask);
}

#[test]
fn a_window_covers_repeats_until_it_ends() {
    let mut e = engine();
    let s = start(40, 10, BASH, GIT, "git push --prune origin");
    e.approve(AskKey::new(&s, "bash"), Some(Duration::from_secs(600)));
    assert_eq!(e.on_start(&s).verdict, Verdict::Allow);
    assert_eq!(e.on_start(&start(41, 10, BASH, GIT, "git push --prune origin")).verdict, Verdict::Allow);
    let mut e = engine();
    e.approve(AskKey::new(&s, "bash"), Some(Duration::ZERO));
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(e.on_start(&s).verdict, Verdict::Ask, "an ended window covers nothing");
}

#[test]
fn an_approval_from_one_parent_does_not_cover_another() {
    let mut e = engine();
    let s = start(50, 10, BASH, GIT, "git push --prune origin");
    e.approve(AskKey::new(&s, "powershell"), None);
    assert_eq!(e.on_start(&s).verdict, Verdict::Ask);
}

#[test]
fn audit_mode_reports_an_ask_and_lets_it_run() {
    let mut e = Engine::new(Policy::from_toml(&POLICY.replace(r#"mode = "enforce""#, r#"mode = "audit""#)).unwrap());
    e.on_start(&start(10, 1, WRAPPER, BASH, "bash"));
    let d = e.on_start(&start(60, 10, BASH, GIT, "git push --prune origin"));
    assert_eq!(d.verdict, Verdict::AuditAsk);
    assert!(d.permits());
}

#[test]
fn the_family_line_names_each_ancestor() {
    let mut e = engine();
    e.on_start(&start(70, 10, BASH, BASH, "bash ./deploy.sh"));
    let line = e.lineage(70);
    assert_eq!(line, vec![("bash".to_string(), "bash ./deploy.sh".to_string()), ("bash".to_string(), "bash".to_string())]);
}

#[test]
fn the_ask_settings_load() {
    let p = Policy::from_toml(POLICY).unwrap();
    assert_eq!(p.ask.approvers, vec!["S-1-5-21-1-2-3-1001"]);
    assert_eq!(p.ask.max_window_minutes, 10);
    assert_eq!(p.ask.prompt_seconds, 120);
    assert_eq!(p.ask.max_pending, 3);
}
