//! pedigree-approve: a stand-in for the approver's phone (decisions D27). It holds an Ed25519 secret key, reads the
//! service's open prompts, and sends answers signed with that key. The service accepts an answer only if a key the
//! policy lists under `[ask] signers` signed it, over that prompt and that answer.
//!
//! Usage:
//!   pedigree-approve keygen <key file>         make a new key; prints the public key to put in the policy
//!   pedigree-approve list                      show the open prompts
//!   pedigree-approve answer <key file> <prompt id> once|deny|window [minutes]
//!
//! The key file is the secret. Whatever can read it can approve, so it belongs where the agent cannot read it: for
//! this stand-in, a file only the approver's own account can read, on an account that is not the agent's. A phone
//! would keep it in its own key store instead. The pipe it talks to is the same one the tray app uses, and the
//! pipe's account checks still apply.

use pedigree::ask::{answer_message, display_safe, from_hex, sign_answer, to_hex, Request, Response, PIPE_NAME};
use std::io::{BufRead, BufReader, Write};
use std::process::exit;

/// How long a signature this tool makes stays valid, in seconds.
const SIGNED_FOR: u64 = 60;

fn ask(req: &Request) -> Response {
    let mut tries = 0;
    let mut pipe = loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(p) => break p,
            Err(e) if e.raw_os_error() == Some(231) && tries < 40 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => fail(&format!("cannot reach the service at {PIPE_NAME}: {e}")),
        }
    };
    let mut line = serde_json::to_vec(req).unwrap_or_default();
    line.push(b'\n');
    if let Err(e) = pipe.write_all(&line) {
        fail(&format!("cannot send: {e}"));
    }
    let mut reply = String::new();
    if let Err(e) = BufReader::new(pipe).read_line(&mut reply) {
        fail(&format!("no reply: {e}"));
    }
    serde_json::from_str(&reply).unwrap_or_else(|e| fail(&format!("bad reply: {e}")))
}

fn fail(msg: &str) -> ! {
    eprintln!("pedigree-approve: {msg}");
    exit(1)
}

fn read_secret(path: &str) -> [u8; 32] {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
    from_hex(text.trim()).and_then(|k| k.try_into().ok()).unwrap_or_else(|| fail(&format!("{path}: not a 32-byte key in hex")))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen", path] => {
            let mut secret = [0u8; 32];
            getrandom::getrandom(&mut secret).unwrap_or_else(|e| fail(&format!("no random source: {e}")));
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .unwrap_or_else(|e| fail(&format!("{path}: {e} (it is never overwritten)")));
            f.write_all(to_hex(&secret).as_bytes()).unwrap_or_else(|e| fail(&format!("{path}: {e}")));
            println!("{}", sign_answer(&secret, b"", 0).key);
        }
        ["list"] => {
            let r = ask(&Request::Poll);
            if let Some(e) = r.error {
                fail(&e);
            }
            if r.prompts.is_empty() {
                println!("no open prompts");
            }
            for p in r.prompts {
                println!("{}  {}s left  {} -> {}", p.id, p.seconds_left, p.parent, display_safe(&p.image, 200));
                println!("    {}", display_safe(&p.command_line, 400));
                println!("    {}", p.reason);
            }
        }
        ["answer", path, id, choice, rest @ ..] => {
            let secret = read_secret(path);
            let id: u64 = id.parse().unwrap_or_else(|_| fail("the prompt id is a number"));
            let minutes: u32 = match (*choice, rest) {
                ("window", [m]) => m.parse().unwrap_or_else(|_| fail("minutes is a number")),
                ("once" | "deny", []) => 0,
                _ => fail("answer once, deny, or window <minutes>"),
            };
            // Sign exactly what the service holds for this prompt, as it reports it.
            let r = ask(&Request::Poll);
            if let Some(e) = r.error {
                fail(&e);
            }
            let p = r.prompts.iter().find(|p| p.id == id).unwrap_or_else(|| fail(&format!("no open prompt {id}")));
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let expires = now + SIGNED_FOR;
            let msg = answer_message(id, &p.parent, &p.image, &p.command_line, choice, minutes, expires);
            let signed = sign_answer(&secret, &msg, expires);
            let r = ask(&Request::Answer { id, choice: choice.to_string(), minutes, signed: Some(signed) });
            match r.error {
                Some(e) => fail(&format!("refused: {e}")),
                None => println!("answered {id}: {choice}{}", if minutes > 0 { format!(" {minutes} minutes") } else { String::new() }),
            }
        }
        _ => {
            eprintln!("usage: pedigree-approve keygen <key file> | list | answer <key file> <prompt id> once|deny|window [minutes]");
            exit(2);
        }
    }
}
