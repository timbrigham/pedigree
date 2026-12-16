//! pedigree-svc: the policy service. It connects to pedigree.sys, receives every process start and exit, decides each
//! start with the engine, and answers the driver.
//!
//! Usage: pedigree-svc <policy.toml> [--trace <file.jsonl>]
//!        pedigree-svc --probe <pid>    (what the service would learn about a running process; no driver needed)
//!
//! Run as SYSTEM or an administrator: the driver's port admits nothing else. It prints one line per decision in scope,
//! like the replay tool. With --trace it also writes every start and exit it received, in the replay trace format, so
//! a live run can be replayed and tested like a recorded one.
//!
//! What the driver sends: pid, parent pid, creating pid, NT image path and command line. The rest is found here:
//! - **Parent.** The creating process, not the reported parent: Windows lets a creator name any parent it can open
//!   (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS), and the engine must not let the agent borrow another program's edges.
//! - **SIDs**, from the new process's token: user and groups.
//! - **Signer**, from the image file's embedded Authenticode signature. Catalog-signed files (most of Windows) come
//!   out unsigned; no policy entry relies on a catalog signer. Read now, so a file swapped between the start and this
//!   read is a race the driver will have to close.

#[cfg(not(windows))]
fn main() {
    eprintln!("pedigree-svc runs only on Windows");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    win::main()
}

#[cfg(windows)]
mod win {
    use pedigree::{Engine, Event, Policy, Start, Verdict};
    use std::ffi::c_void;
    use std::io::Write;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Security::{GetTokenInformation, TokenGroups, TokenUser, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::Storage::FileSystem::{GetLongPathNameW, QueryDosDeviceW};
    use windows_sys::Win32::Storage::InstallableFileSystems::{
        FilterConnectCommunicationPort, FilterGetMessage, FilterReplyMessage, FILTER_MESSAGE_HEADER, FILTER_REPLY_HEADER,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

    // Must match driver/protocol.h.
    const PORT_NAME: &str = r"\PedigreePort";
    const KIND_START: u32 = 1;
    const KIND_EXIT: u32 = 2;
    const VERDICT_ALLOW: u32 = 0;
    const VERDICT_DENY: u32 = 1;
    const MAX_IMAGE: usize = 1024;
    const MAX_COMMAND_LINE: usize = 32767;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MessageHeader {
        kind: u32,
        pid: u32,
        parent_pid: u32,
        creator_pid: u32,
        image_length: u16,
        command_line_length: u16,
        command_line_truncated: u32,
    }

    #[repr(C)]
    struct Received {
        filter: FILTER_MESSAGE_HEADER,
        header: MessageHeader,
        text: [u16; MAX_IMAGE + MAX_COMMAND_LINE],
    }

    #[repr(C)]
    struct Reply {
        filter: FILTER_REPLY_HEADER,
        verdict: u32,
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn open_process(pid: u32) -> Option<Handle> {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        (!h.is_null()).then(|| Handle(h))
    }

    fn image_of(pid: u32) -> Option<String> {
        let p = open_process(pid)?;
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(p.0, 0, buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }

    fn sid_string(sid: *mut c_void) -> Option<String> {
        let mut s = null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 {
            return None;
        }
        let mut n = 0;
        while unsafe { *s.add(n) } != 0 {
            n += 1;
        }
        let out = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(s, n) });
        unsafe { LocalFree(s as _) };
        Some(out)
    }

    fn token_info(token: HANDLE, class: i32) -> Option<Vec<u64>> {
        let mut len = 0u32;
        unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)]; // u64 for alignment
        let ok = unsafe { GetTokenInformation(token, class, buf.as_mut_ptr() as _, len, &mut len) };
        (ok != 0).then_some(buf)
    }

    /// The SIDs on a process's token: the user first, then every group.
    fn sids_of(pid: u32) -> Vec<String> {
        let Some(p) = open_process(pid) else { return Vec::new() };
        let mut token = null_mut();
        if unsafe { OpenProcessToken(p.0, TOKEN_QUERY, &mut token) } == 0 {
            return Vec::new();
        }
        let token = Handle(token);
        let mut out = Vec::new();
        if let Some(buf) = token_info(token.0, TokenUser) {
            let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
            out.extend(sid_string(user.User.Sid));
        }
        if let Some(buf) = token_info(token.0, TokenGroups) {
            let groups = unsafe { &*(buf.as_ptr() as *const TOKEN_GROUPS) };
            let list: &[SID_AND_ATTRIBUTES] =
                unsafe { std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize) };
            out.extend(list.iter().filter_map(|g| sid_string(g.Sid)));
        }
        out
    }

    /// The common name of the file's valid embedded Authenticode signer.
    fn signer_of(path: &str) -> Option<String> {
        let wpath = wide(path);
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wpath.as_ptr(),
            hFile: null_mut(),
            pgKnownSubject: null_mut(),
        };
        let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous = WINTRUST_DATA_0 { pFile: &mut file };
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = unsafe { WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as _) };
        let mut name = None;
        if status == 0 {
            unsafe {
                let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
                let sgnr = if prov.is_null() { null_mut() } else { WTHelperGetProvSignerFromChain(prov, 0, 0, 0) };
                if !sgnr.is_null() && (*sgnr).csCertChain > 0 {
                    let cert = (*(*sgnr).pasCertChain).pCert;
                    let mut buf = [0u16; 512];
                    let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, null(), buf.as_mut_ptr(), 512);
                    if n > 1 {
                        name = Some(String::from_utf16_lossy(&buf[..n as usize - 1]));
                    }
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe { WinVerifyTrust(null_mut(), &mut action, &mut data as *mut _ as _) };
        name
    }

    /// `\??\C:\x` and `\Device\HarddiskVolume3\x` become `C:\x`.
    struct Paths {
        devices: Vec<(String, String)>,
    }
    impl Paths {
        fn new() -> Self {
            let mut devices = Vec::new();
            for letter in b'A'..=b'Z' {
                let drive = format!("{}:", letter as char);
                let mut buf = [0u16; 1024];
                let n = unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
                if n > 0 {
                    let target = String::from_utf16_lossy(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(0)]);
                    devices.push((target, drive));
                }
            }
            Paths { devices }
        }
        /// The DOS path with 8.3 short names expanded: the kernel reports the image as it was named, and PowerShell
        /// retries a refused start under the short name (C:\PROGRA~1\...), which would never match a policy glob.
        fn dos(&self, nt: &str) -> String {
            let path = self.dos_raw(nt);
            if !path.contains('~') {
                return path;
            }
            let mut buf = vec![0u16; 32768];
            let n = unsafe { GetLongPathNameW(wide(&path).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            if n == 0 || n as usize >= buf.len() {
                return path;
            }
            String::from_utf16_lossy(&buf[..n as usize])
        }

        fn dos_raw(&self, nt: &str) -> String {
            if let Some(rest) = nt.strip_prefix(r"\??\") {
                return rest.to_string();
            }
            // Some system processes (conhost) are started by an image path under \SystemRoot.
            if let (Some(head), Some(rest)) = (nt.get(..11), nt.get(11..)) {
                if head.eq_ignore_ascii_case(r"\SystemRoot") {
                    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
                    return format!("{root}{rest}");
                }
            }
            for (device, drive) in &self.devices {
                if let Some(rest) = nt.strip_prefix(device.as_str()) {
                    if rest.starts_with('\\') {
                        return format!("{drive}{rest}");
                    }
                }
            }
            nt.to_string()
        }
    }

    pub fn main() {
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        // --probe <pid>: print what the service would know about a running process, without the driver.
        if args.first().map(String::as_str) == Some("--probe") {
            let pid: u32 = args.get(1).and_then(|a| a.parse().ok()).unwrap_or_else(|| usage());
            let image = image_of(pid).unwrap_or_default();
            println!("image:  {image}");
            println!("signer: {:?}", signer_of(&image));
            println!("sids:   {:?}", sids_of(pid));
            return;
        }
        let trace_path = args.iter().position(|a| a == "--trace").map(|i| {
            let p = args.get(i + 1).cloned().unwrap_or_else(|| usage());
            args.drain(i..=i + 1);
            p
        });
        let [policy_path] = args.as_slice() else { usage() };
        let policy = Policy::load(policy_path.as_ref()).unwrap_or_else(|e| {
            eprintln!("policy: {e}");
            std::process::exit(2);
        });
        let mut trace = trace_path.map(|p| {
            std::fs::OpenOptions::new().create(true).append(true).open(&p).unwrap_or_else(|e| {
                eprintln!("{p}: {e}");
                std::process::exit(2);
            })
        });
        let mut engine = Engine::new(policy);
        let paths = Paths::new();

        let mut port = null_mut();
        let hr = unsafe { FilterConnectCommunicationPort(wide(PORT_NAME).as_ptr(), 0, null(), 0, null(), &mut port) };
        if hr != 0 {
            eprintln!("cannot connect to {PORT_NAME}: HRESULT {hr:#010x}. Is pedigree.sys loaded, and is this elevated?");
            std::process::exit(1);
        }
        let port = Handle(port);
        eprintln!("connected to {PORT_NAME}");

        let mut msg: Box<Received> = unsafe { Box::new(std::mem::zeroed()) };
        loop {
            let hr = unsafe { FilterGetMessage(port.0, &mut msg.filter, size_of::<Received>() as u32, null_mut()) };
            if hr != 0 {
                eprintln!("FilterGetMessage: HRESULT {hr:#010x}");
                std::process::exit(1);
            }
            let h = msg.header;
            if h.kind == KIND_EXIT {
                let ev = Event::Exit { pid: h.pid };
                engine.handle(&ev);
                if let Some(t) = trace.as_mut() {
                    let _ = writeln!(t, "{}", serde_json::to_string(&ev).unwrap());
                }
                continue; // exits are sent without waiting for a reply
            }
            if h.kind != KIND_START {
                continue;
            }

            let il = (h.image_length as usize).min(MAX_IMAGE);
            let cl = (h.command_line_length as usize).min(MAX_COMMAND_LINE);
            let image = paths.dos(&String::from_utf16_lossy(&msg.text[..il]));
            let command_line = String::from_utf16_lossy(&msg.text[il..il + cl]);
            let start = Start {
                pid: h.pid,
                ppid: h.creator_pid,
                parent_image: image_of(h.creator_pid),
                sids: sids_of(h.pid),
                signer: signer_of(&image),
                image,
                command_line,
                truncated: h.command_line_truncated != 0,
            };
            let d = engine.on_start(&start);
            let verdict = if d.permits() { VERDICT_ALLOW } else { VERDICT_DENY };

            let reply = Reply { filter: FILTER_REPLY_HEADER { Status: 0, MessageId: msg.filter.MessageId }, verdict };
            // Exactly the header plus the driver's reply: size_of::<Reply>() includes trailing padding (24 bytes, not
            // 20), and a reply longer than the driver's buffer is refused, so the driver times out and allows.
            let reply_size = (size_of::<FILTER_REPLY_HEADER>() + size_of::<u32>()) as u32;
            let hr = unsafe { FilterReplyMessage(port.0, &reply.filter, reply_size) };

            if let Some(t) = trace.as_mut() {
                let _ = writeln!(t, "{}", serde_json::to_string(&Event::Start(start.clone())).unwrap());
            }
            if d.verdict != Verdict::OutOfScope {
                let v = match d.verdict {
                    Verdict::Allow => "ALLOW",
                    Verdict::Deny => "DENY ",
                    Verdict::Ask => "ASK  ",
                    _ => "AUDIT",
                };
                let spoofed = if h.parent_pid != h.creator_pid { format!(" (reported parent {})", h.parent_pid) } else { String::new() };
                let late = if hr != 0 { format!(" (reply failed, HRESULT {hr:#010x}: the driver allowed it)") } else { String::new() };
                let cmd: String = start.command_line.chars().take(160).collect();
                println!("{v} pid {:>6}  {:<28} {cmd}{spoofed}{late}", start.pid, d.reason);
            }
        }
    }

    fn usage() -> ! {
        eprintln!("usage: pedigree-svc <policy.toml> [--trace <file.jsonl>] | pedigree-svc --probe <pid>");
        std::process::exit(2);
    }
}
