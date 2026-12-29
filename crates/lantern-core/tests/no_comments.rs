use std::path::{Path, PathBuf};

fn workspace_crates() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crate lives in workspace/crates")
        .join("crates")
}

fn strip_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut mode = 0u8;
    let mut i = 0usize;
    while i < len {
        let c = bytes[i];
        let b0 = c as char;
        let b1 = if i + 1 < len { bytes[i + 1] as char } else { '\0' };
        match mode {
            0 => {
                if b0 == '/' && b1 == '/' {
                    while i < len && bytes[i] != b'\n' {
                        out.push(' ');
                        i += 1;
                    }
                } else if b0 == '/' && b1 == '*' {
                    let mut depth = 1usize;
                    i += 2;
                    out.push_str("  ");
                    while i < len && depth > 0 {
                        let d0 = bytes[i] as char;
                        let d1 = if i + 1 < len { bytes[i + 1] as char } else { '\0' };
                        if d0 == '/' && d1 == '*' {
                            depth += 1;
                            out.push_str("  ");
                            i += 2;
                        } else if d0 == '*' && d1 == '/' {
                            depth -= 1;
                            out.push_str("  ");
                            i += 2;
                        } else {
                            if bytes[i] == b'\n' {
                                out.push('\n');
                            } else {
                                out.push(' ');
                            }
                            i += 1;
                        }
                    }
                } else if b0 == 'r' && (b1 == '#' || b1 == '"') {
                    let mut j = i + 1;
                    let mut hashes = 0usize;
                    while j < len && bytes[j] == b'#' {
                        hashes += 1;
                        j += 1;
                    }
                    if j < len && bytes[j] == b'"' {
                        let mut k = j + 1;
                        while k < len {
                            if bytes[k] == b'"' {
                                let mut m = k + 1;
                                let mut got = 0usize;
                                while m < len && bytes[m] == b'#' && got < hashes {
                                    got += 1;
                                    m += 1;
                                }
                                if got == hashes {
                                    break;
                                }
                            }
                            k += 1;
                        }
                        let close = (k + 1 + hashes).min(len);
                        for _ in i..close {
                            out.push(' ');
                        }
                        i = close;
                    } else {
                        out.push(b0);
                        i += 1;
                    }
                } else if b0 == '"' {
                    mode = b'"';
                    out.push(' ');
                    i += 1;
                } else if b0 == '\'' && (b1 == '\\' || (i + 2 < len && bytes[i + 2] == b'\'')) {
                    mode = b'\'';
                    out.push(' ');
                    i += 1;
                } else {
                    if c == b'\n' {
                        out.push('\n');
                    } else {
                        out.push(b0);
                    }
                    i += 1;
                }
            }
            _ => {
                if b0 == '\\' && i + 1 < len {
                    out.push_str("  ");
                    i += 2;
                } else if (mode == b'"' && b0 == '"') || (mode == b'\'' && b0 == '\'') {
                    mode = 0;
                    out.push(' ');
                    i += 1;
                } else {
                    if c == b'\n' {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                    i += 1;
                }
            }
        }
    }
    out
}

#[test]
fn no_rust_source_carries_comments() {
    let root = workspace_crates();
    let mut checked = 0usize;
    let mut offenders: Vec<String> = Vec::new();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let src = std::fs::read_to_string(&path).unwrap();
                let stripped = strip_strings(&src);
                checked += 1;
                for (n, line) in stripped.lines().enumerate() {
                    if line.contains("//") || line.contains("/*") {
                        offenders.push(format!("{}:{}: {}", path.display(), n + 1, line.trim()));
                    }
                }
            }
        }
    }
    assert!(
        checked > 100,
        "the walker found only {checked} files; the workspace layout changed"
    );
    assert!(
        offenders.is_empty(),
        "comments are banned in this codebase (encode the rule in names, types, or tests instead):\n{}",
        offenders.join("\n")
    );
}

#[test]
#[test]
fn the_lexer_catches_a_real_comment() {
    let src = r##"
    fn main() {
        let url = "https://example.com//path";
        let c = 'x';
        let r = r#"not // a comment"#;
        // real comment
        /* block // comment */
    }
    "##;
    let stripped = strip_strings(src);
    assert!(stripped.contains("let url"), "code survives: {stripped}");
    assert!(stripped.contains("fn main"));
    assert!(!stripped.contains("//"), "the // inside the string must not become a comment and must be masked: {stripped}");
    assert!(!stripped.contains("real comment"));
    assert!(!stripped.contains("block"));
}
