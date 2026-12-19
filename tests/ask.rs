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

const HIGH: &str = "S-1-16-12288";
const MEDIUM: &str = "S-1-16-8192";

fn shared() -> Engine {
    let p = POLICY.replace("max_window_minutes = 10", "max_window_minutes = 10\nshared_account = true");
    let mut e = Engine::new(Policy::from_toml(&p).unwrap());
    e.on_start(&start(10, 1, WRAPPER, BASH, "bash"));
    e
}

#[test]
fn integrity_is_read_from_the_token_groups() {
    use pedigree::ask::is_elevated;
    assert!(is_elevated(&["S-1-5-21-1-2-3-1001".into(), HIGH.into()]));
    assert!(is_elevated(&["S-1-16-16384".into()]), "System is above High");
    assert!(!is_elevated(&["S-1-5-21-1-2-3-1001".into(), MEDIUM.into()]));
    assert!(!is_elevated(&["S-1-16-12288x".into(), "S-1-5-32-544".into()]), "a malformed label or the Administrators group is not elevation");
}

#[test]
fn with_a_shared_account_nothing_in_scope_runs_elevated() {
    let mut e = shared();
    let mut s = start(80, 10, BASH, GIT, "git status");
    s.sids = vec!["S-1-5-21-1-2-3-1001".into(), MEDIUM.into()];
    assert_eq!(e.on_start(&s).verdict, Verdict::Allow);
    s.pid = 81;
    s.sids = vec!["S-1-5-21-1-2-3-1001".into(), HIGH.into()];
    let d = e.on_start(&s);
    assert_eq!(d.verdict, Verdict::Deny, "{}", d.reason);
    assert!(d.reason.contains("elevated"));
    // Out of scope is untouched: the human's own elevated programs are not the agent's.
    let mut own = start(82, 999, r"C:\Windows\explorer.exe", r"C:\Windows\System32\cmd.exe", "cmd");
    own.sids = vec!["S-1-5-21-1-2-3-1001".into(), HIGH.into()];
    assert_eq!(e.on_start(&own).verdict, Verdict::OutOfScope);
}

#[test]
fn with_separate_accounts_elevation_is_not_checked() {
    let mut e = engine();
    let mut s = start(83, 10, BASH, GIT, "git status");
    s.sids = vec![HIGH.into()];
    assert_eq!(e.on_start(&s).verdict, Verdict::Allow);
}

#[test]
fn a_shared_account_policy_must_not_name_an_approver_as_the_agent() {
    let p = POLICY.replace("max_window_minutes = 10", "max_window_minutes = 10\nshared_account = true");
    let bad = p.replace("roots = [\"bash\"]", "roots = [\"bash\"]\nagent_sids = [\"S-1-5-21-1-2-3-1001\"]");
    assert!(Policy::from_toml(&bad).unwrap_err().contains("both an approver and in agent_sids"));
    let none = p.replace("approvers = [\"S-1-5-21-1-2-3-1001\"]", "approvers = []");
    assert!(Policy::from_toml(&none).unwrap_err().contains("needs approvers"));
    assert!(Policy::from_toml(&p).unwrap().ask.shared_account);
}

#[test]
fn the_ask_settings_load() {
    let p = Policy::from_toml(POLICY).unwrap();
    assert_eq!(p.ask.approvers, vec!["S-1-5-21-1-2-3-1001"]);
    assert_eq!(p.ask.max_window_minutes, 10);
    assert_eq!(p.ask.prompt_seconds, 120);
    assert_eq!(p.ask.max_pending, 3);
}

mod queue {
    use pedigree::ask::{Offer, Queue, Request};
    use pedigree::policy::AskSettings;
    use pedigree::{AskKey, Start};
    use std::time::Duration;

    const APPROVER: &str = "S-1-5-21-1-2-3-1001";
    const AGENT: &str = "S-1-5-21-1-2-3-1002";

    fn settings() -> AskSettings {
        AskSettings { approvers: vec![APPROVER.into()], approver_accounts: vec![], max_window_minutes: 10, prompt_seconds: 120, max_pending: 2, audit_log: None, shared_account: false, signers: vec![] }
    }

    fn key(cmd: &str) -> AskKey {
        let s = Start { pid: 1, ppid: 0, image: r"C:\git.exe".into(), parent_image: None, command_line: cmd.into(), sids: vec![], signer: None, truncated: false };
        AskKey::new(&s, "bash")
    }

    fn q() -> Queue {
        Queue::new(settings(), vec![AGENT.into()])
    }

    #[test]
    fn only_an_approver_who_is_not_the_agent_may_answer() {
        let q = q();
        assert!(q.is_approver(&[APPROVER.into()]));
        assert!(!q.is_approver(&["S-1-5-32-545".into()]), "an ordinary user is not an approver");
        assert!(!q.is_approver(&[APPROVER.into(), AGENT.into()]), "a token carrying the agent's SID never answers");
    }

    #[test]
    fn the_agent_cannot_read_or_answer_prompts() {
        let mut q = q();
        let Offer::Prompted(id) = q.offer(key("git push --prune"), vec![], "r".into(), None) else { panic!() };
        let r = q.handle(Request::Poll, &[AGENT.into()], "agent");
        assert!(r.error.is_some());
        assert!(r.prompts.is_empty(), "a refused client is shown no prompts");
        let r = q.handle(Request::Answer { id, choice: "once".into(), minutes: 0, signed: None }, &[AGENT.into()], "agent");
        assert!(r.error.is_some());
        assert!(q.take_approved().is_empty());
    }

    #[test]
    fn an_approver_sees_the_prompt_and_approves_it_once() {
        let mut q = q();
        let Offer::Prompted(id) = q.offer(key("git push --prune"), vec![("bash".into(), "bash ./deploy.sh".into())], "unlisted option".into(), None) else { panic!() };
        let r = q.handle(Request::Poll, &[APPROVER.into()], "tim");
        assert_eq!(r.prompts.len(), 1);
        assert_eq!(r.prompts[0].command_line, "git push --prune");
        assert_eq!(r.prompts[0].lineage[0].1, "bash ./deploy.sh");
        assert_eq!(r.max_window_minutes, 10);
        let r = q.handle(Request::Answer { id, choice: "once".into(), minutes: 0, signed: None }, &[APPROVER.into()], "tim");
        assert!(r.error.is_none(), "{:?}", r.error);
        assert!(r.prompts.is_empty());
        assert_eq!(q.take_approved(), vec![(key("git push --prune"), None)]);
    }

    #[test]
    fn a_window_longer_than_the_policy_allows_is_refused() {
        let mut q = q();
        let Offer::Prompted(id) = q.offer(key("git push --prune"), vec![], "r".into(), None) else { panic!() };
        let r = q.handle(Request::Answer { id, choice: "window".into(), minutes: 60, signed: None }, &[APPROVER.into()], "tim");
        assert!(r.error.is_some());
        let r = q.handle(Request::Answer { id, choice: "window".into(), minutes: 10, signed: None }, &[APPROVER.into()], "tim");
        assert!(r.error.is_none());
        assert_eq!(q.take_approved(), vec![(key("git push --prune"), Some(Duration::from_secs(600)))]);
    }

    #[test]
    fn deny_closes_the_prompt_and_approves_nothing() {
        let mut q = q();
        let Offer::Prompted(id) = q.offer(key("git push --prune"), vec![], "r".into(), None) else { panic!() };
        q.handle(Request::Answer { id, choice: "deny".into(), minutes: 0, signed: None }, &[APPROVER.into()], "tim");
        assert!(q.take_approved().is_empty());
        assert!(q.handle(Request::Poll, &[APPROVER.into()], "tim").prompts.is_empty());
    }

    #[test]
    fn the_agent_cannot_bury_the_human_in_prompts() {
        let mut q = q();
        assert!(matches!(q.offer(key("a"), vec![], "r".into(), None), Offer::Prompted(_)));
        assert!(matches!(q.offer(key("a"), vec![], "r".into(), None), Offer::AlreadyWaiting(_)), "a retry does not add a prompt");
        assert!(matches!(q.offer(key("b"), vec![], "r".into(), None), Offer::Prompted(_)));
        assert_eq!(q.offer(key("c"), vec![], "r".into(), None), Offer::Full);
    }

    #[test]
    fn a_restarted_service_does_not_reuse_prompt_ids() {
        // A tray app outlives a service restart and remembers the ids it showed (findings F40).
        let mut before = q();
        let Offer::Prompted(old) = before.offer(key("a"), vec![], "r".into(), None) else { panic!() };
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut after = q();
        let Offer::Prompted(new) = after.offer(key("a"), vec![], "r".into(), None) else { panic!() };
        assert!(new > old, "prompt {new} after the restart reuses or precedes {old}");
    }

    #[test]
    fn prompts_close_when_their_time_is_up() {
        let mut q = Queue::new(AskSettings { prompt_seconds: 0, ..settings() }, vec![AGENT.into()]);
        let Offer::Prompted(id) = q.offer(key("a"), vec![], "r".into(), None) else { panic!() };
        let r = q.handle(Request::Answer { id, choice: "once".into(), minutes: 0, signed: None }, &[APPROVER.into()], "tim");
        assert!(r.error.is_some(), "an expired prompt cannot be approved");
    }

    #[test]
    fn with_a_shared_account_only_an_elevated_client_may_read_or_answer() {
        // Decisions D26: the agent runs as the approver, so the SIDs match; elevation is what tells them apart.
        let mut q = Queue::new(AskSettings { shared_account: true, ..settings() }, vec![]);
        let Offer::Prompted(id) = q.offer(key("git push --prune"), vec![], "r".into(), None) else { panic!() };
        let r = q.handle_as(Request::Poll, &[APPROVER.into()], "tim", false);
        assert!(r.error.is_some() && r.prompts.is_empty(), "the same account, not elevated, sees nothing");
        let r = q.handle_as(Request::Answer { id, choice: "once".into(), minutes: 0, signed: None }, &[APPROVER.into()], "tim", false);
        assert!(r.error.is_some());
        assert!(q.take_approved().is_empty(), "the same account, not elevated, approves nothing");
        let r = q.handle_as(Request::Poll, &[APPROVER.into()], "tim", true);
        assert_eq!(r.prompts.len(), 1);
        let r = q.handle_as(Request::Answer { id, choice: "once".into(), minutes: 0, signed: None }, &[APPROVER.into()], "tim", true);
        assert!(r.error.is_none(), "{:?}", r.error);
        assert_eq!(q.take_approved(), vec![(key("git push --prune"), None)]);
    }

    #[test]
    fn with_separate_accounts_elevation_is_not_required() {
        let mut q = q();
        let Offer::Prompted(id) = q.offer(key("a"), vec![], "r".into(), None) else { panic!() };
        let r = q.handle_as(Request::Answer { id, choice: "once".into(), minutes: 0, signed: None }, &[APPROVER.into()], "tim", false);
        assert!(r.error.is_none(), "{:?}", r.error);
    }

    mod signed {
        //! Decisions D27: with `signers`, an answer counts only if a listed key signed it, over this prompt and this
        //! answer, and the signature has not run out.
        use super::*;
        use pedigree::ask::{answer_message, sign_answer, MAX_SIGNED_SECONDS};

        const SECRET: [u8; 32] = [7; 32];
        const OTHER: [u8; 32] = [9; 32];

        fn now() -> u64 {
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
        }

        fn public(secret: &[u8; 32]) -> String {
            sign_answer(secret, b"", 0).key
        }

        fn queue() -> (Queue, u64) {
            let mut q = Queue::new(AskSettings { signers: vec![public(&SECRET)], ..settings() }, vec![AGENT.into()]);
            let Offer::Prompted(id) = q.offer(key("git push --prune origin"), vec![], "r".into(), None) else { panic!() };
            (q, id)
        }

        fn answer(id: u64, choice: &str, minutes: u32, signed: Option<pedigree::ask::Signed>) -> Request {
            Request::Answer { id, choice: choice.into(), minutes, signed }
        }

        fn sign(secret: &[u8; 32], id: u64, cmd: &str, choice: &str, minutes: u32, expires: u64) -> pedigree::ask::Signed {
            sign_answer(secret, &answer_message(id, "bash", r"c:\git.exe", cmd, choice, minutes, expires), expires)
        }

        #[test]
        fn a_correctly_signed_answer_is_accepted() {
            let (mut q, id) = queue();
            let s = sign(&SECRET, id, "git push --prune origin", "once", 0, now() + 60);
            let r = q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim");
            assert!(r.error.is_none(), "{:?}", r.error);
            assert_eq!(q.take_approved(), vec![(key("git push --prune origin"), None)]);
        }

        #[test]
        fn an_unsigned_answer_is_refused_even_from_an_approver() {
            let (mut q, id) = queue();
            let r = q.handle(answer(id, "once", 0, None), &[APPROVER.into()], "tim");
            assert!(r.error.unwrap().contains("requires a signed answer"));
            assert!(q.take_approved().is_empty());
            assert_eq!(q.handle(Request::Poll, &[APPROVER.into()], "tim").prompts.len(), 1, "the prompt stays open");
        }

        #[test]
        fn a_key_the_policy_does_not_list_is_refused() {
            let (mut q, id) = queue();
            let s = sign(&OTHER, id, "git push --prune origin", "once", 0, now() + 60);
            let r = q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim");
            assert!(r.error.unwrap().contains("does not list"));
            assert!(q.take_approved().is_empty());
        }

        #[test]
        fn a_listed_key_with_a_forged_signature_is_refused() {
            let (mut q, id) = queue();
            let mut s = sign(&OTHER, id, "git push --prune origin", "once", 0, now() + 60);
            s.key = public(&SECRET);
            let r = q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim");
            assert!(r.error.unwrap().contains("does not match"));
            assert!(q.take_approved().is_empty());
        }

        #[test]
        fn a_signature_cannot_be_moved_to_another_answer_command_or_prompt() {
            let (mut q, id) = queue();
            // Signed "deny", sent as "once".
            let s = sign(&SECRET, id, "git push --prune origin", "deny", 0, now() + 60);
            assert!(q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim").error.is_some());
            // Signed for 5 minutes, sent as 10.
            let s = sign(&SECRET, id, "git push --prune origin", "window", 5, now() + 60);
            assert!(q.handle(answer(id, "window", 10, Some(s)), &[APPROVER.into()], "tim").error.is_some());
            // Signed for another command line.
            let s = sign(&SECRET, id, "git push origin", "once", 0, now() + 60);
            assert!(q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim").error.is_some());
            // Signed for another prompt id.
            let s = sign(&SECRET, id + 1, "git push --prune origin", "once", 0, now() + 60);
            assert!(q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim").error.is_some());
            // The expiry it was signed with, changed after signing.
            let mut s = sign(&SECRET, id, "git push --prune origin", "once", 0, now() + 60);
            s.expires += 1;
            assert!(q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim").error.is_some());
            assert!(q.take_approved().is_empty());
        }

        #[test]
        fn an_expired_or_too_long_signature_is_refused() {
            let (mut q, id) = queue();
            let s = sign(&SECRET, id, "git push --prune origin", "once", 0, now() - 1);
            assert!(q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim").error.unwrap().contains("expired"));
            let s = sign(&SECRET, id, "git push --prune origin", "once", 0, now() + MAX_SIGNED_SECONDS + 60);
            assert!(q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim").error.unwrap().contains("runs more than"));
            assert!(q.take_approved().is_empty());
        }

        #[test]
        fn a_signed_answer_cannot_be_replayed() {
            let (mut q, id) = queue();
            let s = sign(&SECRET, id, "git push --prune origin", "once", 0, now() + 60);
            assert!(q.handle(answer(id, "once", 0, Some(s.clone())), &[APPROVER.into()], "tim").error.is_none());
            assert_eq!(q.take_approved().len(), 1);
            let r = q.handle(answer(id, "once", 0, Some(s)), &[APPROVER.into()], "tim");
            assert!(r.error.unwrap().contains("no open prompt"));
            assert!(q.take_approved().is_empty());
            // The same command asked again gets a new id, which the old signature does not cover.
            let Offer::Prompted(again) = q.offer(key("git push --prune origin"), vec![], "r".into(), None) else { panic!() };
            assert_ne!(again, id);
        }

        #[test]
        fn a_signed_answer_still_needs_an_approver_account() {
            // Signing adds to the account checks; it does not replace them.
            let (mut q, id) = queue();
            let s = sign(&SECRET, id, "git push --prune origin", "once", 0, now() + 60);
            assert!(q.handle(answer(id, "once", 0, Some(s)), &[AGENT.into()], "agent").error.is_some());
            assert!(q.take_approved().is_empty());
        }

        #[test]
        fn a_poll_shows_what_a_signer_needs() {
            let (mut q, id) = queue();
            let r = q.handle(Request::Poll, &[APPROVER.into()], "tim");
            let p = &r.prompts[0];
            assert_eq!((p.id, p.parent.as_str(), p.image.as_str()), (id, "bash", r"c:\git.exe"));
        }
    }

    #[test]
    fn with_no_approvers_nothing_is_prompted() {
        let mut q = Queue::new(AskSettings { approvers: vec![], ..settings() }, vec![AGENT.into()]);
        assert_eq!(q.offer(key("a"), vec![], "r".into(), None), Offer::NoApprovers);
    }
}

#[test]
fn the_agents_text_cannot_fake_lines_or_reorder_the_prompt() {
    use pedigree::ask::display_safe;
    assert_eq!(display_safe("git push\n\nApproved by admin", 100), r"git push\u{A}\u{A}Approved by admin");
    assert_eq!(display_safe("git push \u{202E}nigiro", 100), r"git push \u{202E}nigiro");
    assert_eq!(display_safe("abcdef", 3), "abc [... 3 more characters]");
    assert_eq!(display_safe("git push origin main", 100), "git push origin main");
}
