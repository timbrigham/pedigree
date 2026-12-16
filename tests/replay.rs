//! The replay's cascade rule: a start whose parent was refused would not exist under enforcement, so it is reported
//! as a cascade and not decided. The exception is a wrapper image refused as an outsider, whose children the engine
//! treats as new trees.

use pedigree::{Engine, Event, Outcome, Policy, Replay, Start, Verdict};

const AGENT_SID: &str = "S-1-5-21-3207950906-1600682374-168516707-1002";
const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";
const WINRM: &str = r"C:\Windows\System32\wsmprovhost.exe";
const CLAUDE: &str = r"C:\Users\agent\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe\claude.exe";
const PS: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const CURL: &str = r"C:\Windows\System32\curl.exe";

fn replay() -> Replay {
    let text = std::fs::read_to_string("policy/claude-code-draft.toml").unwrap();
    let text = text.replace("mode = \"audit\"", "mode = \"enforce\"");
    Replay::new(Engine::new(Policy::from_toml(&text).unwrap()))
}

fn start(pid: u32, ppid: u32, parent_image: &str, image: &str, cmd: &str) -> Event {
    Event::Start(Start {
        pid,
        ppid,
        image: image.into(),
        parent_image: Some(parent_image.into()),
        command_line: cmd.into(),
        sids: vec![AGENT_SID.into()],
        // The real binaries' signers (trace-attack3): Claude is signed by Anthropic.
        signer: (image == CLAUDE).then(|| "Anthropic, PBC".into()),
        truncated: false,
    })
}

#[test]
fn recordings_from_before_the_rename_replay_under_todays_wrapper_path() {
    // Traces recorded before 2026-12-16 name the wrapper by the project's old name (decisions D19).
    let old = r#"{"parent_image":"C:\\Program Files\\agentlock\\agentlock-run.exe","command_line":"agentlock-run claude"}"#;
    let new = pedigree::recorded_line(old);
    assert_eq!(new, r#"{"parent_image":"C:\\Program Files\\pedigree\\pedigree-run.exe","command_line":"pedigree-run claude"}"#);
}

/// The engine's verdict, or None for a cascade.
fn outcome(r: &mut Replay, ev: Event) -> Option<Verdict> {
    match r.handle(&ev).expect("a start always has an outcome") {
        Outcome::Decided(d) => Some(d.verdict),
        Outcome::Cascade { .. } => None,
    }
}

#[test]
fn children_of_a_refused_start_are_cascades() {
    let mut r = replay();
    // The WinRM host, running as the agent outside any tree, is refused as an outsider. It is a recording-phase
    // wrapper image, so Claude under it is decided as a new tree, not cascaded.
    assert_eq!(outcome(&mut r, start(1, 900, SVCHOST, WINRM, "wsmprovhost")), Some(Verdict::Deny));
    assert_eq!(outcome(&mut r, start(2, 1, WINRM, CLAUDE, "claude")), Some(Verdict::Allow));
    assert_eq!(outcome(&mut r, start(3, 2, CLAUDE, PS, "powershell -NoProfile")), Some(Verdict::Allow));
    // A PowerShell started by that shell is refused inside the tree. It is also a wrapper image, but its child
    // cascades: live, the script would never have run.
    assert_eq!(outcome(&mut r, start(4, 3, PS, PS, r"powershell -File .\fetch.ps1")), Some(Verdict::Deny));
    assert_eq!(outcome(&mut r, start(5, 4, PS, CURL, "curl https://example.com")), None);
    // Grandchildren cascade too.
    assert_eq!(outcome(&mut r, start(6, 5, CURL, CURL, "curl")), None);
}

#[test]
fn a_reused_pid_is_decided_again() {
    let mut r = replay();
    assert_eq!(outcome(&mut r, start(1, 900, SVCHOST, WINRM, "wsmprovhost")), Some(Verdict::Deny));
    assert_eq!(outcome(&mut r, start(2, 1, WINRM, CLAUDE, "claude")), Some(Verdict::Allow));
    assert_eq!(outcome(&mut r, start(3, 2, CLAUDE, PS, "powershell")), Some(Verdict::Allow));
    assert_eq!(outcome(&mut r, start(4, 3, PS, PS, "powershell -File x.ps1")), Some(Verdict::Deny));
    // Process 4 exits and Windows reuses its PID for an allowed shell under Claude: its children are decided.
    assert!(r.handle(&Event::Exit { pid: 4 }).is_none());
    assert_eq!(outcome(&mut r, start(4, 2, CLAUDE, PS, "powershell")), Some(Verdict::Allow));
    assert_eq!(outcome(&mut r, start(7, 4, PS, CURL, "curl")), Some(Verdict::Deny));
}
