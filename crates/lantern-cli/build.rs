use std::fs;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=assets/cryptobench");
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let scenarios = Path::new(&manifest).join("assets/cryptobench/scenarios");
    let mut dirs: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(&scenarios) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() || !path.join("bug.json").is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                continue;
            }
            dirs.push(name.to_string());
        }
    }
    dirs.sort();
    dirs.dedup();
    let mut code = String::from("pub static SCENARIO_JSON: &[(&str, &str)] = &[");
    for name in &dirs {
        code.push_str(&format!(
            "({name:?}, include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/assets/cryptobench/scenarios/{name}/bug.json\"))),"
        ));
    }
    code.push_str("];");
    let out_dir = std::env::var("OUT_DIR").unwrap_or_default();
    let out_path = Path::new(&out_dir).join("cryptobench_registry.rs");
    if let Some(parent) = out_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&out_path, code).expect("write cryptobench registry");
}
