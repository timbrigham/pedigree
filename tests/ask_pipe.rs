//! The ask pipe's access rules, on this machine (decisions D24): the service is started in its pipe-only test mode
//! with policies that name, or do not name, the account running the test.
#![cfg(windows)]

use pedigree::ask::{Request, Response, PIPE_NAME};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

fn my_sid() -> String {
    let out = Command::new("whoami").args(["/user", "/fo", "csv", "/nh"]).output().unwrap();
    let line = String::from_utf8_lossy(&out.stdout).to_string();
    line.trim().rsplit(',').next().unwrap().trim_matches('"').to_string()
}

struct Service {
    child: Child,
    stdout: BufReader<std::process::ChildStdout>,
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start the service's pipe-only mode with a policy of `approvers` and `agent_sids`, offering `prompts`.
fn service(dir: &std::path::Path, approvers: &[&str], agents: &[&str], prompts: &[&str]) -> Service {
    let list = |v: &[&str]| v.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>().join(", ");
    let policy = dir.join("ask-pipe.toml");
    std::fs::write(
        &policy,
        format!("profile = \"ask-pipe\"\nagent_sids = [{}]\n\n[ask]\napprovers = [{}]\nmax_window_minutes = 5\n", list(agents), list(approvers)),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pedigree-svc"))
        .arg("--ask-test")
        .arg(&policy)
        .args(prompts)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    assert!(line.contains("listening"), "service did not listen: {line}");
    let stdout = BufReader::new(child.stdout.take().unwrap());
    Service { child, stdout }
}

fn send(req: &Request) -> std::io::Result<Response> {
    let mut pipe = std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME)?;
    let mut line = serde_json::to_vec(req).unwrap();
    line.push(b'\n');
    pipe.write_all(&line)?;
    let mut reply = String::new();
    BufReader::new(pipe).read_line(&mut reply)?;
    Ok(serde_json::from_str(&reply).unwrap())
}

// One test, run in order: the pipe name is machine-wide and has one instance.
#[test]
fn only_an_approver_who_is_not_the_agent_can_open_the_pipe() {
    let dir = std::env::temp_dir().join(format!("pedigree-ask-pipe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let me = my_sid();

    // An approver sees the prompt and approves it; the service passes the approval on.
    {
        let mut svc = service(&dir, &[&me], &[], &["git push --prune origin"]);
        let mut offered = String::new();
        svc.stdout.read_line(&mut offered).unwrap();
        assert!(offered.contains("Prompted"), "{offered}");
        let r = send(&Request::Poll).unwrap();
        assert!(r.error.is_none(), "{:?}", r.error);
        assert_eq!(r.prompts.len(), 1);
        assert_eq!(r.prompts[0].command_line, "git push --prune origin");
        let r = send(&Request::Answer { id: r.prompts[0].id, choice: "window".into(), minutes: 5, signed: None }).unwrap();
        assert!(r.error.is_none(), "{:?}", r.error);
        let mut approved = String::new();
        svc.stdout.read_line(&mut approved).unwrap();
        assert!(approved.contains("approved \"git push --prune origin\""), "{approved}");
        // Longer than the policy allows: refused by the service, whatever the client asks.
        let r = send(&Request::Answer { id: 999, choice: "window".into(), minutes: 60, signed: None }).unwrap();
        assert!(r.error.is_some());
    }

    // The agent's account cannot open it, even when it is also named as an approver.
    {
        let _svc = service(&dir, &[&me], &[&me], &[]);
        let e = send(&Request::Poll).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(5), "{e}");
    }

    // An account that is not an approver cannot open it.
    {
        let _svc = service(&dir, &["S-1-5-32-546"], &[], &[]);
        let e = send(&Request::Poll).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(5), "{e}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
