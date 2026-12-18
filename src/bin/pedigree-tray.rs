//! pedigree-tray: the approver's prompt (decisions D24). It runs in the approver's own session, as the approver, sits
//! in the notification area, and asks the service once a second for prompts. Each prompt is shown as a dialog: what
//! would run, the family line it came from, the signer and the rule that asked, with allow once, allow for the longest
//! window the policy offers, or deny. The dialog closes by itself when the policy's `prompt_seconds` run out, or when
//! the service stops listing its prompt; closing it, or letting it lapse, leaves the start refused.
//!
//! It decides nothing. The service checks every answer against the policy's `[ask]` section and the answering
//! account, and refuses the agent's account outright: this program only shows and relays.
//!
//! Usage: pedigree-tray            (no arguments; quit from the icon's menu)

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("pedigree-tray runs only on Windows");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    win::main()
}

#[cfg(windows)]
mod win {
    use pedigree::ask::{display_safe, PromptView, Request, Response, PIPE_NAME};
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::io::{BufRead, BufReader, Write};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Controls::{
        TaskDialogIndirect, TASKDIALOGCONFIG, TASKDIALOG_BUTTON, TDE_FOOTER, TDF_ALLOW_DIALOG_CANCELLATION,
        TDF_CALLBACK_TIMER, TDF_USE_COMMAND_LINKS, TDM_CLICK_BUTTON, TDM_UPDATE_ELEMENT_TEXT, TDN_CREATED, TDN_TIMER,
        TD_SHIELD_ICON,
    };
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DispatchMessageW, GetCursorPos,
        GetMessageW, LoadIconW, PostQuitMessage, RegisterClassW, SendMessageW, SetForegroundWindow, SetTimer,
        SetWindowPos, TrackPopupMenu, TranslateMessage, HWND_TOPMOST, IDCANCEL, IDI_SHIELD, MF_STRING, MSG,
        SWP_NOMOVE, SWP_NOSIZE, TPM_RIGHTBUTTON, WM_APP, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_RBUTTONUP,
        WM_TIMER, WNDCLASSW,
    };

    const WM_TRAY: u32 = WM_APP + 1;
    const MENU_QUIT: usize = 1;
    const ONCE: i32 = 101;
    const WINDOW: i32 = 102;
    const DENY: i32 = 103;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn copy_into(dst: &mut [u16], s: &str) {
        let w: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
        dst[..w.len()].copy_from_slice(&w);
        dst[w.len()] = 0;
    }

    /// One request to the service, one response. The pipe has one instance, so a busy pipe is retried briefly.
    fn ask_service(req: &Request) -> Result<Response, String> {
        let mut tries = 0;
        let mut pipe = loop {
            match std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
                Ok(p) => break p,
                Err(e) if e.raw_os_error() == Some(231) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) if e.raw_os_error() == Some(5) => return Err("the service refused this account".into()),
                Err(e) => return Err(format!("service not reachable: {e}")),
            }
        };
        let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        line.push(b'\n');
        pipe.write_all(&line).map_err(|e| e.to_string())?;
        let mut reply = String::new();
        BufReader::new(pipe).read_line(&mut reply).map_err(|e| e.to_string())?;
        let r: Response = serde_json::from_str(&reply).map_err(|e| format!("bad reply: {e}"))?;
        match &r.error {
            Some(e) => Err(e.clone()),
            None => Ok(r),
        }
    }

    struct State {
        hwnd: HWND,
        showing: bool,
        /// Prompts already shown: a prompt the human closed is not shown again.
        seen: HashSet<u64>,
        status: String,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State { hwnd: null_mut(), showing: false, seen: HashSet::new(), status: String::new() });
    }

    fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid
    }

    fn set_tip(hwnd: HWND, text: &str) {
        let mut nid = icon_data(hwnd);
        nid.uFlags = NIF_TIP;
        copy_into(&mut nid.szTip, text);
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    fn balloon(hwnd: HWND, title: &str, text: &str) {
        let mut nid = icon_data(hwnd);
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_WARNING;
        copy_into(&mut nid.szInfoTitle, title);
        copy_into(&mut nid.szInfo, text);
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) };
    }

    /// Ask the service for prompts; show the first one not yet shown.
    fn tick() {
        let hwnd = STATE.with(|s| s.borrow().hwnd);
        if STATE.with(|s| s.borrow().showing) {
            return;
        }
        let r = ask_service(&Request::Poll);
        let status = match &r {
            Ok(r) if r.prompts.is_empty() => "pedigree: no commands waiting".to_string(),
            Ok(r) => format!("pedigree: {} command(s) waiting for you", r.prompts.len()),
            Err(e) => format!("pedigree: {e}"),
        };
        let changed = STATE.with(|s| {
            let mut s = s.borrow_mut();
            let c = s.status != status;
            s.status = status.clone();
            c
        });
        if changed {
            set_tip(hwnd, &status);
        }
        let Ok(r) = r else { return };
        // Forget prompts the service no longer lists, so a new prompt is never mistaken for an old one (findings F40).
        let next = STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.seen.retain(|id| r.prompts.iter().any(|p| p.id == *id));
            r.prompts.iter().find(|p| !s.seen.contains(&p.id)).cloned()
        });
        let Some(p) = next else { return };
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.seen.insert(p.id);
            s.showing = true;
        });
        balloon(hwnd, "pedigree: a command needs your approval", &display_safe(&p.command_line, 200));
        let (answer, gone) = show(&p, r.max_window_minutes);
        STATE.with(|s| s.borrow_mut().showing = false);
        if gone {
            balloon(hwnd, "pedigree: that prompt was withdrawn", "The service no longer lists it; the command stays refused.");
            return;
        }
        let req = match answer {
            // Unsigned: where the policy names signers (D27), the tray app cannot answer, and the stand-in approver
            // (pedigree-approve) or a phone must.
            ONCE => Some(Request::Answer { id: p.id, choice: "once".into(), minutes: 0, signed: None }),
            WINDOW => Some(Request::Answer { id: p.id, choice: "window".into(), minutes: r.max_window_minutes, signed: None }),
            DENY => Some(Request::Answer { id: p.id, choice: "deny".into(), minutes: 0, signed: None }),
            _ => None, // closed or lapsed: no answer, and the prompt expires refused
        };
        if let Some(req) = req {
            if let Err(e) = ask_service(&req) {
                balloon(hwnd, "pedigree: the answer was not accepted", &e);
            }
        }
    }

    /// Seconds the dialog may stay open, and the prompt it shows, passed to its callback.
    struct Countdown {
        id: u64,
        seconds: u64,
        shown: u64,
        checked: u64,
        /// The service answered and no longer lists this prompt: answered elsewhere, expired, or the service restarted.
        gone: bool,
    }

    /// Seconds between the dialog's checks that the service still lists its prompt.
    const CHECK_EVERY: u64 = 2;

    unsafe extern "system" fn dialog_proc(hwnd: HWND, msg: i32, wparam: WPARAM, _lparam: LPARAM, data: isize) -> i32 {
        let c = unsafe { &mut *(data as *mut Countdown) };
        if msg == TDN_CREATED {
            // In front of other windows, so the human sees it while working elsewhere.
            unsafe { SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE) };
            unsafe { SetForegroundWindow(hwnd) };
        }
        if msg == TDN_TIMER {
            let elapsed = wparam as u64 / 1000;
            if elapsed >= c.checked + CHECK_EVERY {
                c.checked = elapsed;
                // A dialog must not outlive its prompt (findings F40): an answer to it would reach nothing. Only a reply
                // that omits the prompt closes it; while the service cannot be reached, the dialog stays.
                if let Ok(r) = ask_service(&Request::Poll) {
                    if !r.prompts.iter().any(|p| p.id == c.id) {
                        c.gone = true;
                        unsafe { SendMessageW(hwnd, TDM_CLICK_BUTTON as u32, IDCANCEL as usize, 0) };
                        return 0;
                    }
                }
            }
            if elapsed >= c.seconds {
                unsafe { SendMessageW(hwnd, TDM_CLICK_BUTTON as u32, IDCANCEL as usize, 0) };
            } else if elapsed != c.shown {
                c.shown = elapsed;
                let footer = wide(&footer_text(c.seconds - elapsed));
                unsafe { SendMessageW(hwnd, TDM_UPDATE_ELEMENT_TEXT as u32, TDE_FOOTER as usize, footer.as_ptr() as isize) };
            }
        }
        0
    }

    fn footer_text(left: u64) -> String {
        format!("Closes in {left} s. Closing it, or letting it lapse, leaves the command refused.")
    }

    /// Show one prompt; returns the button pressed, or IDCANCEL, and whether the service stopped listing the prompt.
    fn show(p: &PromptView, max_window: u32) -> (i32, bool) {
        // The family line, oldest first, ending in the program that would start. Repeats are collapsed: Claude Code
        // runs each command through several nested shells (ask1-live: bash, bash, bash).
        let program = p.image.rsplit('\\').next().unwrap_or(&p.image).to_string();
        let mut ids: Vec<String> = p.lineage.iter().rev().map(|(id, _)| id.clone()).collect();
        ids.push(program.clone());
        let mut chain: Vec<(String, usize)> = Vec::new();
        for id in ids {
            match chain.last_mut() {
                Some((last, n)) if *last == id => *n += 1,
                _ => chain.push((id, 1)),
            }
        }
        let chain: Vec<String> =
            chain.into_iter().map(|(id, n)| if n > 1 { format!("{id} \u{00D7}{n}") } else { id }).collect();
        let title = wide("pedigree: approve a command?");
        let instruction = wide(&format!("The agent wants to run {}", chain.join(" \u{2192} ")));
        let content = format!(
            "Command line, as the agent wrote it:\n{}\n\nProgram: {}\nSigner: {}\nAsked because: {}",
            display_safe(&p.command_line, 600),
            p.image,
            p.signer.as_deref().unwrap_or("unsigned"),
            display_safe(&p.reason, 200),
        );
        let content = wide(&content);
        // The parents' command lines, nearest first, behind "details": Claude Code's shells carry a long preamble and
        // read the typed command from their input, so these say less than the command line above.
        let mut parents = String::from("Started by, nearest first:");
        for (id, cmd) in p.lineage.iter().take(6) {
            parents += &format!("\n\n{id}: {}", display_safe(cmd, 300));
        }
        let parents = wide(&parents);
        let show_parents = wide("Show the parents' command lines");
        let hide_parents = wide("Hide the parents' command lines");
        let once = wide("Allow once\nThis exact command, the next time it is tried.");
        let window = wide(&format!("Allow for {max_window} minutes\nThis exact command, as often as it is tried."));
        let deny = wide("Deny\nIt stays refused.");
        let mut buttons = vec![TASKDIALOG_BUTTON { nButtonID: ONCE, pszButtonText: once.as_ptr() }];
        if max_window > 0 {
            buttons.push(TASKDIALOG_BUTTON { nButtonID: WINDOW, pszButtonText: window.as_ptr() });
        }
        buttons.push(TASKDIALOG_BUTTON { nButtonID: DENY, pszButtonText: deny.as_ptr() });
        let footer = wide(&footer_text(p.seconds_left));
        let mut countdown = Countdown { id: p.id, seconds: p.seconds_left, shown: 0, checked: 0, gone: false };

        let mut cfg: TASKDIALOGCONFIG = unsafe { std::mem::zeroed() };
        cfg.cbSize = size_of::<TASKDIALOGCONFIG>() as u32;
        cfg.hInstance = unsafe { GetModuleHandleW(null()) };
        cfg.dwFlags = TDF_CALLBACK_TIMER | TDF_ALLOW_DIALOG_CANCELLATION | TDF_USE_COMMAND_LINKS;
        cfg.pszWindowTitle = title.as_ptr();
        cfg.Anonymous1.pszMainIcon = TD_SHIELD_ICON;
        cfg.pszMainInstruction = instruction.as_ptr();
        cfg.pszContent = content.as_ptr();
        cfg.cButtons = buttons.len() as u32;
        cfg.pButtons = buttons.as_ptr();
        cfg.nDefaultButton = DENY;
        cfg.pszFooter = footer.as_ptr();
        if !p.lineage.is_empty() {
            cfg.pszExpandedInformation = parents.as_ptr();
            cfg.pszCollapsedControlText = show_parents.as_ptr();
            cfg.pszExpandedControlText = hide_parents.as_ptr();
        }
        cfg.pfCallback = Some(dialog_proc);
        cfg.lpCallbackData = &mut countdown as *mut Countdown as isize;
        let mut pressed = 0i32;
        let hr = unsafe { TaskDialogIndirect(&cfg, &mut pressed, null_mut(), null_mut()) };
        if hr != 0 {
            return (IDCANCEL, false);
        }
        (pressed, countdown.gone)
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_TIMER => {
                tick();
                0
            }
            WM_TRAY if matches!(lparam as u32, WM_RBUTTONUP | WM_CONTEXTMENU) => {
                let menu = unsafe { CreatePopupMenu() };
                let quit = wide("Quit pedigree-tray (prompts will then be refused)");
                unsafe { AppendMenuW(menu, MF_STRING, MENU_QUIT, quit.as_ptr()) };
                let mut pt = POINT { x: 0, y: 0 };
                unsafe { GetCursorPos(&mut pt) };
                unsafe { SetForegroundWindow(hwnd) };
                unsafe { TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, null()) };
                unsafe { DestroyMenu(menu) };
                0
            }
            WM_COMMAND if wparam & 0xffff == MENU_QUIT => {
                let nid = icon_data(hwnd);
                unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
                unsafe { PostQuitMessage(0) };
                0
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    pub fn main() {
        let class = wide("pedigree-tray");
        let hinstance = unsafe { GetModuleHandleW(null()) };
        let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = hinstance;
        wc.lpszClassName = class.as_ptr();
        unsafe { RegisterClassW(&wc) };
        let hwnd = unsafe {
            CreateWindowExW(0, class.as_ptr(), class.as_ptr(), 0, 0, 0, 0, 0, null_mut(), null_mut(), hinstance, null())
        };
        STATE.with(|s| s.borrow_mut().hwnd = hwnd);

        let mut nid = icon_data(hwnd);
        nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = unsafe { LoadIconW(null_mut(), IDI_SHIELD) };
        copy_into(&mut nid.szTip, "pedigree: starting");
        unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
        unsafe { SetTimer(hwnd, 1, 1000, None) };
        tick();

        let mut msg: MSG = unsafe { std::mem::zeroed() };
        while unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) } > 0 {
            unsafe { TranslateMessage(&msg) };
            unsafe { DispatchMessageW(&msg) };
        }
    }
}
