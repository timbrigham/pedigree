//! agentlock-run: the wrapper, first version. It starts one program and waits for it.
//!
//! Usage: agentlock-run <program> [arguments...]
//!
//! It checks nothing itself. The driver and policy service apply the policy to every start, the wrapper's own
//! start of Claude included (the options rule of decision D16). Its job is to be the root of an agent tree: the policy names its image under
//! `wrapper`, or declares it as a program that may start `claude`. It is installed where the agent cannot write
//! (C:\Program Files\agentlock), so the agent cannot replace it.
//!
//! Later versions will launch the program under the agent account and register the root with the policy service.

use std::process::{exit, Command};

fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(program) = args.next() else {
        eprintln!("usage: agentlock-run <program> [arguments...]");
        exit(2);
    };
    match Command::new(&program).args(args).status() {
        Ok(status) => exit(status.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("agentlock-run: cannot start {}: {e}", program.to_string_lossy());
            exit(127);
        }
    }
}
