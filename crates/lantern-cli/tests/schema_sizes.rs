use lantern_agent::roles::{role, RoleId};
use lantern_tools::registry::Registry;

#[test]
fn print_schema_sizes() {
    let mut config = lantern_core::config::Config::load().unwrap();
    config.paths =
        lantern_core::config::Paths::new(std::env::temp_dir().join("lantern-schema-measure"));
    config.paths.ensure().unwrap();
    let r = Registry::new(&config).unwrap();
    let focus = role(RoleId::Pentester).focus;
    let mut sizes: Vec<(usize, String)> = r
        .defs_for(focus)
        .iter()
        .map(|d| {
            let s = serde_json::to_string(&d.parameters).unwrap_or_default();
            (s.len() / 4, format!("{:>6} tok  {}", s.len() / 4, d.name))
        })
        .collect();
    sizes.sort_by(|a, b| b.0.cmp(&a.0));
    for (tok, line) in sizes.iter().take(20) {
        println!("{line}  ({tok})");
    }
    let total: usize = sizes.iter().map(|(t, _)| t).sum();
    println!("TOTAL ~{total} tokens across {} tools", sizes.len());
}
