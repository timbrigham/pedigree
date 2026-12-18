//! pedigree-run: the wrapper, first version. It starts one program and waits for it.
//!
//! Usage: pedigree-run <program> [arguments...]
//!
//! It checks one thing itself: it will not run elevated (decisions D26). Where the agent shares the approver's
//! account, elevation is all that separates the approver's tray app from the agent, so the agent must never start
//! elevated; where the agent has its own account, that account is never an administrator, so the check costs nothing.
//! With a shared account the policy service also refuses any elevated start in the agent's tree, Claude's own start
//! included; it does not check the wrapper itself. It applies the policy to every start in the tree, the wrapper's
//! start of Claude included (the options rule of decision D16). The wrapper's job is to be the root of an agent tree: the policy names
//! its image under `wrapper`, or declares it as a program that may start `claude`. It is installed where the agent
//! cannot write (C:\Program Files\pedigree), so the agent cannot replace it.
//!
//! Later versions will launch the program under the agent account and register the root with the policy service.

use std::process::{exit, Command};

fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(program) = args.next() else {
        eprintln!("usage: pedigree-run <program> [arguments...]");
        exit(2);
    };
    if elevated() {
        eprintln!("pedigree-run: refusing to start an agent elevated; run it from a window that is not \"Run as administrator\"");
        exit(126);
    }
    match Command::new(&program).args(args).status() {
        Ok(status) => exit(status.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("pedigree-run: cannot start {}: {e}", program.to_string_lossy());
            exit(127);
        }
    }
}

#[cfg(windows)]
fn elevated() -> bool {
    use pedigree::os::{sids_of_token, Handle};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return true; // cannot tell: refuse
    }
    pedigree::ask::is_elevated(&sids_of_token(&Handle(token)))
}

#[cfg(not(windows))]
fn elevated() -> bool {
    false
}
