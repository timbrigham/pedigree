//! pedigree-watch: what a policy would decide on this machine, with no driver. It reads process starts from Windows'
//! own kernel trace (ETW) and prints each decision in an agent tree, like the replay tool. It never blocks anything:
//! ETW reports a start after the fact, so it can only watch (decisions D25).
//!
//! Usage: pedigree-watch <policy.toml> [--trace <file.jsonl>]
//!
//! Run it as an administrator, then start Claude Code. A process whose image matches one of the policy's roots (the
//! `claude` program) and whose parent is not already in a tree is taken as the start of an agent tree, as if the
//! wrapper had started it; so the wrapper's own refusals, such as the options that turn off Claude Code's permission
//! checks, are shown too. The policy runs in audit mode whatever its file says, so a refused process's children are
//! still followed. With --trace it also writes every start and exit in the replay trace format.
//!
//! What ETW gives: pid, parent pid, the user's SID, the command line, and (from the image-load event) the full image
//! path. Group SIDs and the signer are read here, while the process or its file still exists. The parent is the
//! reported parent, which a creator can choose; the driver uses the creating process instead.

#[cfg(not(windows))]
fn main() {
    eprintln!("pedigree-watch runs only on Windows");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    win::main()
}

#[cfg(windows)]
mod win {
    use pedigree::os::{account_sids, image_of, sid_string, signer_of, sids_of, wide, Paths};
    use pedigree::policy::Mode;
    use pedigree::{glob, Engine, Event, Policy, Start, Verdict};
    use std::collections::HashMap;
    use std::io::Write;
    use std::ptr::null;
    use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use windows_sys::core::GUID;
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use windows_sys::Win32::System::Diagnostics::Etw::{
        ControlTraceW, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
        EVENT_TRACE_FLAG_IMAGE_LOAD, EVENT_TRACE_FLAG_PROCESS, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
        EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
    };

    const SESSION: &str = "pedigree-watch";
    /// Our own session's id: a private system-logger session, so it does not take the one "NT Kernel Logger".
    const SESSION_GUID: GUID = GUID::from_u128(0x5f2b6a4e_8c1d_4e7a_9b3f_2d6c1e0a7b51);
    const PROCESS: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
    const IMAGE_LOAD: GUID = GUID::from_u128(0x2cb15d1d_5fc1_11d2_abe1_00a0c911f518);
    const EVENT_HEADER_FLAG_32_BIT_HEADER: u16 = 0x20;
    /// How long a start waits for its image-load event before it is decided with what is known.
    const JOIN_WAIT: Duration = Duration::from_secs(3);

    enum Raw {
        Start { pid: u32, ppid: u32, user: Option<String>, command_line: String },
        Image { pid: u32, nt_path: String },
        Exit { pid: u32 },
    }

    static EVENTS: OnceLock<Mutex<Sender<Raw>>> = OnceLock::new();

    fn u32_at(d: &[u8], o: usize) -> Option<u32> {
        Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?))
    }
    fn u64_at(d: &[u8], o: usize) -> Option<u64> {
        Some(u64::from_le_bytes(d.get(o..o + 8)?.try_into().ok()?))
    }
    /// A NUL-terminated UTF-16 string at `o`, which need not be aligned. Returns it and the offset after the NUL.
    fn utf16_at(d: &[u8], mut o: usize) -> Option<(String, usize)> {
        let mut units = Vec::new();
        loop {
            let u = u16::from_le_bytes(d.get(o..o + 2)?.try_into().ok()?);
            o += 2;
            if u == 0 {
                return Some((String::from_utf16_lossy(&units), o));
            }
            units.push(u);
        }
    }

    /// Process Start, version 3 or 4 (64-bit): UniqueProcessKey, ProcessId, ParentId, SessionId, ExitStatus,
    /// DirectoryTableBase, Flags (version 4 only), UserSID, ImageFileName (ANSI), CommandLine (UTF-16).
    fn parse_start(d: &[u8], version: u8) -> Option<Raw> {
        let pid = u32_at(d, 8)?;
        let ppid = u32_at(d, 12)?;
        let mut o = 32 + if version >= 4 { 4 } else { 0 };
        // UserSID is a TOKEN_USER (a pointer and attributes, 16 bytes) followed by the SID, or a zero pointer alone.
        let user = if u64_at(d, o)? == 0 {
            o += 8;
            None
        } else {
            o += 16;
            let count = *d.get(o + 1)? as usize;
            let len = 8 + 4 * count;
            let mut sid = vec![0u64; len.div_ceil(8)];
            let bytes = d.get(o..o + len)?;
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), sid.as_mut_ptr() as *mut u8, len) };
            o += len;
            sid_string(sid.as_mut_ptr() as _)
        };
        o += d.get(o..)?.iter().position(|&b| b == 0)? + 1; // ImageFileName: the file name only, not its path; not used
        let (command_line, _) = utf16_at(d, o)?;
        Some(Raw::Start { pid, ppid, user, command_line })
    }

    unsafe extern "system" fn on_event(rec: *mut EVENT_RECORD) {
        let rec = &*rec;
        let h = &rec.EventHeader;
        if h.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 || rec.UserData.is_null() {
            return;
        }
        let d = std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize);
        let (guid, op) = (h.ProviderId, h.EventDescriptor.Opcode);
        let same = |g: &GUID| g.data1 == guid.data1 && g.data2 == guid.data2 && g.data3 == guid.data3 && g.data4 == guid.data4;
        let raw = if same(&PROCESS) && op == 1 {
            parse_start(d, h.EventDescriptor.Version)
        } else if same(&PROCESS) && op == 2 {
            u32_at(d, 8).map(|pid| Raw::Exit { pid })
        } else if same(&IMAGE_LOAD) && (op == 10 || op == 3) {
            // Image_Load: ImageBase, ImageSize, ProcessId, checksum, timestamp, signature level and type, reserved,
            // DefaultBase, four reserved, FileName.
            u32_at(d, 16).and_then(|pid| utf16_at(d, 56).map(|(nt_path, _)| Raw::Image { pid, nt_path }))
        } else {
            None
        };
        if let (Some(raw), Some(tx)) = (raw, EVENTS.get()) {
            let _ = tx.lock().map(|tx| tx.send(raw));
        }
    }

    fn properties() -> Vec<u64> {
        let name = wide(SESSION);
        let size = size_of::<EVENT_TRACE_PROPERTIES>() + name.len() * 2;
        let mut buf = vec![0u64; size.div_ceil(8)];
        let p = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
        p.Wnode.BufferSize = size as u32;
        p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.Wnode.ClientContext = 1; // query performance counter timestamps
        p.Wnode.Guid = SESSION_GUID;
        p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        p.EnableFlags = EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_IMAGE_LOAD;
        p.FlushTimer = 1;
        p.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        buf
    }

    fn stop_session() {
        let mut p = properties();
        unsafe { ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, wide(SESSION).as_ptr(), p.as_mut_ptr() as _, EVENT_TRACE_CONTROL_STOP) };
    }

    unsafe extern "system" fn on_ctrl(_: u32) -> i32 {
        stop_session();
        0 // let the default handler end the process
    }

    fn start_session() {
        let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
        let mut p = properties();
        let mut rc = unsafe { StartTraceW(&mut handle, wide(SESSION).as_ptr(), p.as_mut_ptr() as _) };
        if rc == 183 {
            // ERROR_ALREADY_EXISTS: left over from a run that was killed. Stop it and start again.
            stop_session();
            p = properties();
            rc = unsafe { StartTraceW(&mut handle, wide(SESSION).as_ptr(), p.as_mut_ptr() as _) };
        }
        if rc != 0 {
            let hint = if rc == 5 { ": run this as an administrator" } else { "" };
            eprintln!("cannot start the trace session: error {rc}{hint}");
            std::process::exit(1);
        }
        unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
    }

    fn consume() {
        let mut name = wide(SESSION);
        let mut log: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        log.LoggerName = name.as_mut_ptr();
        log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Anonymous2.EventRecordCallback = Some(on_event);
        let h = unsafe { OpenTraceW(&mut log) };
        if h.Value == u64::MAX {
            eprintln!("cannot open the trace session: error {}", std::io::Error::last_os_error());
            std::process::exit(1);
        }
        let rc = unsafe { ProcessTrace(&h, 1, null(), null()) };
        eprintln!("trace ended: error {rc}");
        std::process::exit(1);
    }

    struct Partial {
        start: Option<(u32, Option<String>, String)>,
        image: Option<String>,
        seen: Instant,
    }

    pub fn main() {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        let trace_path = args.iter().position(|a| a == "--trace").map(|i| {
            let p = args.get(i + 1).cloned().unwrap_or_else(|| usage());
            args.drain(i..=i + 1);
            p
        });
        let [policy_path] = args.as_slice() else { usage() };
        let (mut policy, local) = Policy::load_with_local(policy_path.as_ref()).unwrap_or_else(|e| {
            eprintln!("policy: {e}");
            std::process::exit(2);
        });
        if let Some(l) = local {
            eprintln!("local: {l}");
        }
        policy.resolve_accounts(&account_sids).unwrap_or_else(|e| {
            eprintln!("policy: {e}");
            std::process::exit(2);
        });
        policy.mode = Mode::Audit;
        let mut trace = trace_path.map(|p| {
            std::fs::OpenOptions::new().create(true).append(true).open(&p).unwrap_or_else(|e| {
                eprintln!("{p}: {e}");
                std::process::exit(2);
            })
        });
        // The images that start an agent tree: the roots' own images.
        let root_images: Vec<String> = policy
            .roots
            .iter()
            .filter_map(|r| policy.program(r))
            .flat_map(|p| p.image.iter().cloned())
            .collect();
        let wrapper = policy.wrapper.first().cloned();
        let mut engine = Engine::new(policy);
        let paths = Paths::new();

        let (tx, rx) = channel();
        let _ = EVENTS.set(Mutex::new(tx));
        start_session();
        std::thread::spawn(consume);
        eprintln!("watching: start Claude Code now. Nothing is blocked; Ctrl+C stops.");

        let mut partial: HashMap<u32, Partial> = HashMap::new();
        let mut images: HashMap<u32, String> = HashMap::new();
        let mut noted_unmatched = false;
        loop {
            let (ready, exit): (Vec<u32>, Option<u32>) = match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(Raw::Start { pid, ppid, user, command_line }) => {
                    let e = partial.entry(pid).or_insert(Partial { start: None, image: None, seen: Instant::now() });
                    e.start = Some((ppid, user, command_line));
                    (if e.image.is_some() { vec![pid] } else { vec![] }, None)
                }
                Ok(Raw::Image { pid, nt_path }) => {
                    let exe = nt_path.to_ascii_lowercase().ends_with(".exe");
                    match partial.get_mut(&pid) {
                        Some(e) if exe && e.image.is_none() => {
                            e.image = Some(paths.dos(&nt_path));
                            (if e.start.is_some() { vec![pid] } else { vec![] }, None)
                        }
                        None if exe && !images.contains_key(&pid) => {
                            // Before its start event, or a process that was running before this one began.
                            partial.insert(pid, Partial { start: None, image: Some(paths.dos(&nt_path)), seen: Instant::now() });
                            (vec![], None)
                        }
                        _ => (vec![], None),
                    }
                }
                Ok(Raw::Exit { pid }) => {
                    // Decide a start still waiting for its image before forgetting the process.
                    (partial.get(&pid).filter(|e| e.start.is_some()).map(|_| pid).into_iter().collect(), Some(pid))
                }
                Err(RecvTimeoutError::Timeout) => (vec![], None),
                Err(RecvTimeoutError::Disconnected) => return,
            };
            // Starts that waited too long for an image, and image-only entries of processes that never start.
            let now = Instant::now();
            let mut due: Vec<u32> = partial
                .iter()
                .filter(|(_, e)| now.duration_since(e.seen) > JOIN_WAIT)
                .map(|(&pid, _)| pid)
                .collect();
            due.extend(ready);
            for pid in due {
                let Some(e) = partial.remove(&pid) else { continue };
                if let Some(image) = &e.image {
                    images.insert(pid, image.clone());
                }
                let Some((ppid, user, command_line)) = e.start else { continue };
                let image = e
                    .image
                    .or_else(|| image_of(pid))
                    .unwrap_or_else(|| pedigree::cmdline::split(&command_line).first().cloned().unwrap_or_default());
                let mut sids = sids_of(pid);
                if sids.is_empty() {
                    sids.extend(user);
                }
                let mut start = Start {
                    pid,
                    ppid,
                    parent_image: images.get(&ppid).cloned().or_else(|| image_of(ppid)),
                    sids,
                    signer: signer_of(&image),
                    image,
                    command_line,
                    truncated: false,
                };
                let is_root = root_images.iter().any(|g| glob::matches(g, &start.image, true));
                let mut note = String::new();
                if is_root && engine.lineage(ppid).is_empty() {
                    if let Some(w) = &wrapper {
                        note = format!(" (a new agent tree; started by {})", start.parent_image.as_deref().unwrap_or("?"));
                        start.parent_image = Some(w.clone());
                    }
                } else if !is_root && !noted_unmatched && start.image.to_ascii_lowercase().ends_with(r"\claude.exe") {
                    noted_unmatched = true;
                    eprintln!("note: {} is not the policy's claude program, so its children are not watched. Add its path to the policy.", start.image);
                }
                if let Some(t) = trace.as_mut() {
                    let _ = writeln!(t, "{}", serde_json::to_string(&Event::Start(start.clone())).unwrap());
                }
                let d = engine.on_start(&start);
                let v = match d.verdict {
                    Verdict::OutOfScope => continue,
                    Verdict::Allow => "ALLOW",
                    Verdict::Deny | Verdict::AuditDeny => "DENY ",
                    Verdict::Ask | Verdict::AuditAsk => "ASK  ",
                };
                // One line per decision: a command line can hold line breaks (python -c "...").
                let cmd: String = start.command_line.chars().take(160).map(|c| if c.is_control() { ' ' } else { c }).collect();
                println!("{v} pid {:>6}  {:<28} {cmd}{note}", start.pid, d.reason);
                let _ = std::io::stdout().flush();
            }
            if let Some(pid) = exit {
                images.remove(&pid);
                let ev = Event::Exit { pid };
                engine.handle(&ev);
                if let Some(t) = trace.as_mut() {
                    let _ = writeln!(t, "{}", serde_json::to_string(&ev).unwrap());
                }
            }
        }
    }

    fn usage() -> ! {
        eprintln!("usage: pedigree-watch <policy.toml> [--trace <file.jsonl>]   (as an administrator)");
        std::process::exit(2);
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A Process Start payload as Windows 11 writes it (version 4, 64-bit), with a SID S-1-5-21-1-2-3-1001.
        fn payload(with_sid: bool) -> Vec<u8> {
            let mut d = Vec::new();
            d.extend(0xffffu64.to_le_bytes()); // UniqueProcessKey
            d.extend(4242u32.to_le_bytes()); // ProcessId
            d.extend(17u32.to_le_bytes()); // ParentId
            d.extend(1u32.to_le_bytes()); // SessionId
            d.extend(259i32.to_le_bytes()); // ExitStatus
            d.extend(0x1000u64.to_le_bytes()); // DirectoryTableBase
            d.extend(0u32.to_le_bytes()); // Flags
            if with_sid {
                d.extend(0xdeadu64.to_le_bytes()); // TOKEN_USER: SID pointer
                d.extend(0u64.to_le_bytes()); // attributes and padding
                d.extend([1u8, 5, 0, 0, 0, 0, 0, 5]); // revision, 5 sub-authorities, NT authority
                for sub in [21u32, 1, 2, 3, 1001] {
                    d.extend(sub.to_le_bytes());
                }
            } else {
                d.extend(0u64.to_le_bytes());
            }
            d.extend(b"git.exe\0");
            for u in "git push --prune origin".encode_utf16().chain(Some(0)) {
                d.extend(u.to_le_bytes());
            }
            d
        }

        #[test]
        fn a_process_start_is_read() {
            let Some(Raw::Start { pid, ppid, user, command_line }) = parse_start(&payload(true), 4) else { panic!() };
            assert_eq!((pid, ppid), (4242, 17));
            assert_eq!(user.as_deref(), Some("S-1-5-21-1-2-3-1001"));
            assert_eq!(command_line, "git push --prune origin");
        }

        #[test]
        fn a_start_with_no_user_is_read() {
            let Some(Raw::Start { user, command_line, .. }) = parse_start(&payload(false), 4) else { panic!() };
            assert_eq!(user, None);
            assert_eq!(command_line, "git push --prune origin");
        }

        #[test]
        fn an_image_load_is_read() {
            let mut d = vec![0u8; 56];
            d[16..20].copy_from_slice(&4242u32.to_le_bytes());
            for u in r"\Device\HarddiskVolume4\Windows\System32\cmd.exe".encode_utf16().chain(Some(0)) {
                d.extend(u.to_le_bytes());
            }
            let Some((path, _)) = utf16_at(&d, 56) else { panic!() };
            assert_eq!((u32_at(&d, 16), path.as_str()), (Some(4242), r"\Device\HarddiskVolume4\Windows\System32\cmd.exe"));
        }

        #[test]
        fn a_cut_payload_is_dropped() {
            let d = payload(true);
            assert!(parse_start(&d[..d.len() - 4], 4).is_none());
        }
    }
}
