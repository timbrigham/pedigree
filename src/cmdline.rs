//! Split a Windows command line into arguments the way the Microsoft C runtime (and CommandLineToArgvW) does.
//!
//! The process-creation callback hands us one string, not an argv array. Each program is free to parse that string
//! its own way (cmd.exe does), so token rules are a best effort for programs that use the standard rules.

pub fn split(cmdline: &str) -> Vec<String> {
    let chars: Vec<char> = cmdline.chars().collect();
    let mut args = Vec::new();
    let mut i = 0;

    // argv[0]: quoted up to the next quote, or unquoted up to whitespace. No backslash processing.
    while i < chars.len() && chars[i].is_whitespace() {
        i += 1;
    }
    if i < chars.len() {
        let mut first = String::new();
        if chars[i] == '"' {
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                first.push(chars[i]);
                i += 1;
            }
            i += 1; // closing quote
            while i < chars.len() && !chars[i].is_whitespace() {
                first.push(chars[i]);
                i += 1;
            }
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                first.push(chars[i]);
                i += 1;
            }
        }
        args.push(first);
    }

    // Remaining arguments: standard backslash and quote rules.
    loop {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut arg = String::new();
        let mut quoted = false;
        while i < chars.len() {
            let c = chars[i];
            if c == '\\' {
                let mut n = 0;
                while i < chars.len() && chars[i] == '\\' {
                    n += 1;
                    i += 1;
                }
                if i < chars.len() && chars[i] == '"' {
                    arg.extend(std::iter::repeat('\\').take(n / 2));
                    if n % 2 == 1 {
                        arg.push('"');
                        i += 1;
                    }
                } else {
                    arg.extend(std::iter::repeat('\\').take(n));
                }
            } else if c == '"' {
                if quoted && i + 1 < chars.len() && chars[i + 1] == '"' {
                    arg.push('"'); // "" inside quotes is a literal quote
                    i += 2;
                } else {
                    quoted = !quoted;
                    i += 1;
                }
            } else if c.is_whitespace() && !quoted {
                break;
            } else {
                arg.push(c);
                i += 1;
            }
        }
        args.push(arg);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn basic() {
        assert_eq!(
            split(r#""C:\Program Files\Git\cmd\git.exe" -C . push --force"#),
            vec![r"C:\Program Files\Git\cmd\git.exe", "-C", ".", "push", "--force"]
        );
    }

    #[test]
    fn quotes_and_backslashes() {
        assert_eq!(split(r#"a.exe "b c" d\\"e f" g\"h"#), vec!["a.exe", "b c", r#"d\e f"#, r#"g"h"#]);
        assert_eq!(split(r#"a.exe "x""y""#), vec!["a.exe", r#"x"y"#]);
        assert_eq!(split(r"C:\dir\a.exe tail\\"), vec![r"C:\dir\a.exe", r"tail\\"]);
    }
}
