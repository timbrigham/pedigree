//! Case-insensitive glob matching for image paths and argument tokens.
//!
//! `?` matches one character, `*` matches any run of characters. In path mode `*` stops at a path separator and
//! `**` crosses separators. Forward slashes are treated as backslashes in path mode.

fn fold(s: &str, path: bool) -> Vec<char> {
    s.chars()
        .flat_map(|c| c.to_lowercase())
        .map(|c| if path && c == '/' { '\\' } else { c })
        .collect()
}

/// Match `text` against `pattern`. `path` selects path mode.
pub fn matches(pattern: &str, text: &str, path: bool) -> bool {
    let p = fold(pattern, path);
    let t = fold(text, path);
    let mut memo = vec![vec![None; t.len() + 1]; p.len() + 1];
    go(&p, &t, 0, 0, path, &mut memo)
}

/// Match a token against `pattern` with case kept: for option names, where `-d` and `-D` differ.
pub fn matches_case(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut memo = vec![vec![None; t.len() + 1]; p.len() + 1];
    go(&p, &t, 0, 0, false, &mut memo)
}

fn go(p: &[char], t: &[char], i: usize, j: usize, path: bool, memo: &mut Vec<Vec<Option<bool>>>) -> bool {
    if let Some(r) = memo[i][j] {
        return r;
    }
    let r = if i == p.len() {
        j == t.len()
    } else if p[i] == '*' {
        let double = path && i + 1 < p.len() && p[i + 1] == '*';
        let next = if double { i + 2 } else { i + 1 };
        // Zero characters, or consume one (if allowed) and stay on this star.
        go(p, t, next, j, path, memo)
            || (j < t.len()
                && (double || !path || t[j] != '\\')
                && go(p, t, i, j + 1, path, memo))
    } else if j < t.len() && (p[i] == '?' && !(path && t[j] == '\\') || p[i] == t[j]) {
        go(p, t, i + 1, j + 1, path, memo)
    } else {
        false
    };
    memo[i][j] = Some(r);
    r
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn paths() {
        assert!(matches(r"C:\Program Files\Git\cmd\git.exe", r"c:\program files\git\CMD\GIT.EXE", true));
        assert!(matches(r"C:\Users\*\.local\bin\claude.exe", r"C:\Users\agent\.local\bin\claude.exe", true));
        assert!(!matches(r"C:\Users\*\claude.exe", r"C:\Users\agent\sub\claude.exe", true));
        assert!(matches(r"C:\Users\**\claude.exe", r"C:\Users\agent\sub\claude.exe", true));
        assert!(matches("C:/Windows/System32/*.exe", r"C:\Windows\System32\cmd.exe", true));
    }

    #[test]
    fn tokens() {
        assert!(matches("--force*", "--force-with-lease", false));
        assert!(matches("-f", "-F", false));
        assert!(!super::matches_case("-d", "-D"));
        assert!(super::matches_case("--format=*", "--format=%H"));
        assert!(!matches("-f", "-fq", false));
    }
}
