//! Keep the documentation honest: every policy key the engine accepts must appear in docs/policy-reference.md, and
//! the TOML examples there must load.

use pedigree::Policy;

const REFERENCE: &str = "docs/policy-reference.md";

/// Policy keys, read from the serde structs in src/policy.rs: each `pub name:` field, under its serde rename if any.
fn policy_keys() -> Vec<String> {
    let src = std::fs::read_to_string("src/policy.rs").unwrap();
    let mut keys = Vec::new();
    let mut rename: Option<String> = None;
    for line in src.lines().map(str::trim) {
        if line.starts_with("#[serde(") {
            if let Some(i) = line.find("rename = \"") {
                let rest = &line[i + 10..];
                rename = rest.find('"').map(|j| rest[..j].to_string());
            }
            continue;
        }
        if line.starts_with("///") || line.starts_with("#[") {
            continue;
        }
        let field = line.strip_prefix("pub ").or_else(|| {
            // Fields of the Child::Edge variant are not `pub`.
            line.split_once(':').filter(|(n, t)| {
                !n.contains(' ') && !n.is_empty() && (t.trim().starts_with("String") || t.trim().starts_with("Option<ArgRules>"))
            }).map(|_| line)
        });
        if let Some(f) = field {
            if let Some((name, _)) = f.split_once(':') {
                if !name.contains(' ') && !name.contains('(') {
                    keys.push(rename.take().unwrap_or_else(|| name.to_string()));
                    continue;
                }
            }
        }
        rename = None;
    }
    keys.sort();
    keys.dedup();
    keys
}

#[test]
fn every_policy_key_is_documented() {
    let doc = std::fs::read_to_string(REFERENCE).unwrap();
    let keys = policy_keys();
    assert!(keys.len() > 15, "found only {keys:?}; the key scanner is broken");
    let missing: Vec<_> = keys.iter().filter(|k| !doc.contains(&format!("`{k}`"))).collect();
    assert!(missing.is_empty(), "policy keys missing from {REFERENCE}: {missing:?}");
}

#[test]
fn reference_example_loads() {
    let doc = std::fs::read_to_string(REFERENCE).unwrap();
    let example = doc.split("## Example").nth(1).expect("an Example section");
    let toml = example.split("```toml").nth(1).and_then(|s| s.split("```").next()).expect("a toml block");
    Policy::from_toml(toml).unwrap_or_else(|e| panic!("the example in {REFERENCE} does not load: {e}"));
}

#[test]
fn shipped_policies_load() {
    for entry in std::fs::read_dir("policy").unwrap() {
        let path = entry.unwrap().path();
        // local.toml is a user's additions (D31), not a policy.
        if path.extension().is_some_and(|e| e == "toml") && path.file_name().is_some_and(|n| n != "local.toml") {
            Policy::load(&path).unwrap_or_else(|e| panic!("{e}"));
        }
    }
}

#[test]
fn local_example_applies_to_the_draft() {
    let doc = std::fs::read_to_string(REFERENCE).unwrap();
    let section = doc.split("## `local.toml`").nth(1).expect("a local.toml section");
    let toml = section.split("```toml").nth(1).and_then(|s| s.split("```").next()).expect("a toml block");
    let mut p = Policy::load(std::path::Path::new("policy/claude-code-draft.toml")).unwrap();
    p.apply_local(toml).unwrap_or_else(|e| panic!("the local.toml example in {REFERENCE} does not apply to the draft: {e}"));
}
