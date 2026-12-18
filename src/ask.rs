//! The prompt queue behind the third verdict (decisions D24). The service owns it: the engine refuses a start an
//! `ask` rule matched, the service offers it here, the approver's tray app reads the queue and answers, and an approved
//! answer goes back to the engine as an approval. Everything the human may do is checked here, against the policy's
//! `[ask]` section, not in the tray app.
//!
//! Platform-neutral: the named pipe that carries requests to the tray app is in the service.

use crate::engine::AskKey;
use crate::policy::AskSettings;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::time::{Duration, Instant, SystemTime};

/// The pipe the service listens on and the tray app connects to. One JSON request line, one JSON response line.
pub const PIPE_NAME: &str = r"\\.\pipe\pedigree-ask";

/// Longest request the service reads, in bytes.
pub const MAX_REQUEST: usize = 4096;

/// Text the agent wrote (a command line), made safe to show a human: control characters, and the invisible and
/// direction-changing characters that could fake a line or reorder what is read, are shown as `\u{..}` escapes, and
/// the text is cut to `max` characters with the cut marked.
pub fn display_safe(text: &str, max: usize) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{061C}')
    };
    let mut out = String::new();
    for (n, c) in text.chars().enumerate() {
        if n == max {
            out.push_str(&format!(" [... {} more characters]", text.chars().count() - max));
            break;
        }
        if hidden(c) {
            out.push_str(&format!("\\u{{{:X}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a token's groups put it at High integrity or above: Windows lists the integrity level among the groups as
/// `S-1-16-<level>`, and 12288 is High (an elevated administrator), 16384 System.
pub fn is_elevated(sids: &[String]) -> bool {
    sids.iter().any(|s| s.strip_prefix("S-1-16-").and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n >= 12288))
}

/// One start waiting for an answer.
#[derive(Debug, Clone)]
struct Prompt {
    id: u64,
    key: AskKey,
    lineage: Vec<(String, String)>,
    reason: String,
    signer: Option<String>,
    created: Instant,
}

/// What the tray app is shown for one prompt.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PromptView {
    pub id: u64,
    /// The parent program id the approval would cover; part of what a signed answer signs.
    #[serde(default)]
    pub parent: String,
    /// The program that would start, and its command line exactly as the agent wrote it.
    pub image: String,
    pub command_line: String,
    pub signer: Option<String>,
    /// The parent program and its ancestors, nearest first: (program id, command line).
    pub lineage: Vec<(String, String)>,
    /// The rule that asked.
    pub reason: String,
    /// Seconds left before the prompt closes unanswered.
    pub seconds_left: u64,
}

/// A request from the tray app, one JSON object per line.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Request {
    /// List the open prompts.
    Poll,
    /// Answer one. `choice` is "once", "window" or "deny"; `minutes` only for "window". `signed` is required when the
    /// policy names `signers` (decisions D27).
    Answer {
        id: u64,
        choice: String,
        #[serde(default)]
        minutes: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signed: Option<Signed>,
    },
}

/// The approver's signature on one answer (decisions D27).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Signed {
    /// Unix time in seconds after which the service refuses this answer.
    pub expires: u64,
    /// The signer's Ed25519 public key, 64 hex digits; must be one of the policy's `signers`.
    pub key: String,
    /// Ed25519 signature over [`answer_message`], 128 hex digits.
    pub signature: String,
}

/// Longest an answer's signature may be valid for, in seconds, so a signed answer cannot be kept for later.
pub const MAX_SIGNED_SECONDS: u64 = 600;

/// The exact bytes an approver signs: what would start (parent program, image, command line, as the service holds
/// them), which prompt, the answer, and when the signature ends. Encoded as a JSON array, so no field can run into
/// another. A signature over one prompt or one answer is no use for any other.
#[allow(clippy::too_many_arguments)]
pub fn answer_message(id: u64, parent: &str, image: &str, command_line: &str, choice: &str, minutes: u32, expires: u64) -> Vec<u8> {
    serde_json::to_vec(&("pedigree-answer-v1", id, parent, image, command_line, choice, minutes, expires)).unwrap_or_default()
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// Check one signed answer against the policy's signers and the clock. `now` is Unix time in seconds.
pub fn check_signed(signers: &[String], msg: &[u8], s: &Signed, now: u64) -> Result<(), String> {
    use ed25519_dalek::{Signature, VerifyingKey};
    if !signers.iter().any(|k| k.eq_ignore_ascii_case(&s.key)) {
        return Err("the answer is signed by a key the policy does not list".into());
    }
    if s.expires < now {
        return Err("the answer's signature has expired".into());
    }
    if s.expires > now + MAX_SIGNED_SECONDS {
        return Err(format!("the answer's signature runs more than {MAX_SIGNED_SECONDS} seconds"));
    }
    let key: [u8; 32] = from_hex(&s.key).and_then(|k| k.try_into().ok()).ok_or("the key is not 32 bytes of hex")?;
    let sig: [u8; 64] = from_hex(&s.signature).and_then(|k| k.try_into().ok()).ok_or("the signature is not 64 bytes of hex")?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| "the key is not a valid Ed25519 key")?;
    key.verify_strict(msg, &Signature::from_bytes(&sig)).map_err(|_| "the signature does not match this prompt and answer".to_string())
}

/// Sign an answer with a 32-byte Ed25519 secret key (the stand-in approver, and tests).
pub fn sign_answer(secret: &[u8; 32], msg: &[u8], expires: u64) -> Signed {
    use ed25519_dalek::{Signer, SigningKey};
    let k = SigningKey::from_bytes(secret);
    Signed { expires, key: to_hex(k.verifying_key().as_bytes()), signature: to_hex(&k.sign(msg).to_bytes()) }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The service's reply, one JSON object per line.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Response {
    #[serde(default)]
    pub prompts: Vec<PromptView>,
    /// How long a prompt stays on screen, and the longest window an approval may have: the tray app shows only
    /// choices the policy allows.
    pub prompt_seconds: u32,
    pub max_window_minutes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What became of an offered start.
#[derive(Debug, Clone, PartialEq)]
pub enum Offer {
    /// A prompt is open with this id.
    Prompted(u64),
    /// The same start is already waiting; no second prompt.
    AlreadyWaiting(u64),
    /// `max_pending` prompts are already open: refused without a prompt.
    Full,
    /// The policy names no approver: refused without a prompt.
    NoApprovers,
}

pub struct Queue {
    settings: AskSettings,
    agent_sids: Vec<String>,
    prompts: Vec<Prompt>,
    next_id: u64,
    /// Approvals given and not yet handed to the engine.
    approved: Vec<(AskKey, Option<Duration>)>,
    audit: Option<std::fs::File>,
}

impl Queue {
    pub fn new(settings: AskSettings, agent_sids: Vec<String>) -> Self {
        let audit = settings.audit_log.as_ref().and_then(|p| {
            std::fs::OpenOptions::new().create(true).append(true).open(p).map_err(|e| eprintln!("ask audit log {p}: {e}")).ok()
        });
        // Prompt ids must not repeat when the service restarts: a tray app that is still running remembers the ids it
        // has shown, and would take a new prompt with an old id for one it already showed (findings F40). So they
        // count up from the time the queue was made, in milliseconds.
        let next_id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_millis() as u64);
        Queue { settings, agent_sids, prompts: Vec::new(), next_id, approved: Vec::new(), audit }
    }

    fn log(&mut self, line: &str) {
        if let Some(f) = self.audit.as_mut() {
            let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let _ = writeln!(f, "{t} {line}");
        }
    }

    fn expire(&mut self, now: Instant) {
        let limit = Duration::from_secs(self.settings.prompt_seconds as u64);
        let (gone, kept): (Vec<_>, Vec<_>) = self.prompts.drain(..).partition(|p| now.duration_since(p.created) >= limit);
        self.prompts = kept;
        for p in gone {
            self.log(&format!("EXPIRED id={} {:?}", p.id, p.key.command_line));
        }
    }

    /// Offer a start an `ask` rule matched. The start itself is already refused; this decides whether a human sees it.
    pub fn offer(&mut self, key: AskKey, lineage: Vec<(String, String)>, reason: String, signer: Option<String>) -> Offer {
        let now = Instant::now();
        self.expire(now);
        if self.settings.approvers.is_empty() {
            self.log(&format!("NO-APPROVERS {:?}", key.command_line));
            return Offer::NoApprovers;
        }
        if let Some(p) = self.prompts.iter().find(|p| p.key == key) {
            return Offer::AlreadyWaiting(p.id);
        }
        if self.prompts.len() >= self.settings.max_pending as usize {
            self.log(&format!("FULL {:?}", key.command_line));
            return Offer::Full;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.log(&format!("ASK id={id} parent={} image={:?} {:?} ({reason})", key.parent, key.image, key.command_line));
        self.prompts.push(Prompt { id, key, lineage, reason, signer, created: now });
        Offer::Prompted(id)
    }

    /// Whether a client carrying these SIDs may answer: one of them is an approver, and none is the agent's.
    pub fn is_approver(&self, sids: &[String]) -> bool {
        let has = |list: &[String], sid: &String| list.iter().any(|a| a.eq_ignore_ascii_case(sid));
        !sids.iter().any(|s| has(&self.agent_sids, s)) && sids.iter().any(|s| has(&self.settings.approvers, s))
    }

    fn response(&self, now: Instant) -> Response {
        let limit = self.settings.prompt_seconds as u64;
        Response {
            prompts: self
                .prompts
                .iter()
                .map(|p| PromptView {
                    id: p.id,
                    parent: p.key.parent.clone(),
                    image: p.key.image.clone(),
                    command_line: p.key.command_line.clone(),
                    signer: p.signer.clone(),
                    lineage: p.lineage.clone(),
                    reason: p.reason.clone(),
                    seconds_left: limit.saturating_sub(now.duration_since(p.created).as_secs()),
                })
                .collect(),
            prompt_seconds: self.settings.prompt_seconds,
            max_window_minutes: self.settings.max_window_minutes,
            error: None,
        }
    }

    /// Handle one request from a client carrying `sids` (its token's user and groups), named `who` in the audit log,
    /// whose token is not elevated. See [`Queue::handle_as`].
    pub fn handle(&mut self, req: Request, sids: &[String], who: &str) -> Response {
        self.handle_as(req, sids, who, false)
    }

    /// Handle one request. `elevated` says whether the client's token is at High integrity or above; with
    /// `shared_account` (decisions D26) only such a client may read or answer, since the agent runs under the same
    /// account and only elevation tells the human's tray app from the agent.
    pub fn handle_as(&mut self, req: Request, sids: &[String], who: &str, elevated: bool) -> Response {
        let now = Instant::now();
        self.expire(now);
        // A refused client is told why and shown no prompts.
        let refuse = |q: &Self, why: &str| Response { prompts: Vec::new(), error: Some(why.into()), ..q.response(now) };
        if !self.is_approver(sids) {
            self.log(&format!("REFUSED-CLIENT {who}"));
            return refuse(self, "not an approver");
        }
        if self.settings.shared_account && !elevated {
            self.log(&format!("REFUSED-CLIENT {who} (not elevated)"));
            return refuse(self, "not elevated: with a shared account, only an elevated tray app may answer");
        }
        let error = match req {
            Request::Poll => None,
            Request::Answer { id, choice, minutes, signed } => match self.prompts.iter().position(|p| p.id == id) {
                None => Some(format!("no open prompt {id}")),
                Some(i) => {
                    // With signers (D27), the answer must be signed over this prompt as the service holds it, so
                    // a client that can reach the pipe but holds no key cannot answer, and a signature cannot be
                    // moved to another prompt or another answer.
                    let unsigned = if self.settings.signers.is_empty() {
                        None
                    } else {
                        let k = &self.prompts[i].key;
                        let msg = answer_message(id, &k.parent, &k.image, &k.command_line, &choice, minutes, signed.as_ref().map_or(0, |s| s.expires));
                        match signed.as_ref() {
                            None => Some("the policy requires a signed answer".to_string()),
                            Some(s) => check_signed(&self.settings.signers, &msg, s, unix_now()).err(),
                        }
                    };
                    if let Some(why) = unsigned {
                        self.log(&format!("REFUSED-ANSWER id={id} by {who}: {why}"));
                        return Response { error: Some(why), ..self.response(now) };
                    }
                    let by = match &signed {
                        Some(s) => format!("{who} key={}", &s.key[..16.min(s.key.len())]),
                        None => who.to_string(),
                    };
                    let who = by.as_str();
                    let window = match choice.as_str() {
                        "once" => Ok(Some(None)),
                        "deny" => Ok(None),
                        "window" if minutes == 0 => Err("a window needs minutes".to_string()),
                        "window" if minutes > self.settings.max_window_minutes => {
                            Err(format!("the policy allows at most {} minutes", self.settings.max_window_minutes))
                        }
                        "window" => Ok(Some(Some(Duration::from_secs(minutes as u64 * 60)))),
                        other => Err(format!("unknown choice {other:?}")),
                    };
                    match window {
                        Err(e) => Some(e),
                        Ok(w) => {
                            let p = self.prompts.remove(i);
                            match w {
                                Some(win) => {
                                    let what = win.map_or("once".to_string(), |d| format!("{} minutes", d.as_secs() / 60));
                                    self.log(&format!("APPROVED id={} by {who} for {what} {:?}", p.id, p.key.command_line));
                                    self.approved.push((p.key, win));
                                }
                                None => self.log(&format!("DENIED id={} by {who} {:?}", p.id, p.key.command_line)),
                            }
                            None
                        }
                    }
                }
            },
        };
        Response { error, ..self.response(now) }
    }

    /// Approvals given since the last call, for the engine.
    pub fn take_approved(&mut self) -> Vec<(AskKey, Option<Duration>)> {
        std::mem::take(&mut self.approved)
    }
}
