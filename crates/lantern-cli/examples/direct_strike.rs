use lantern_core::budget::Budget;
use lantern_core::config::Config;
use lantern_core::scope::Scope;
use lantern_tools::ctx::ToolCtx;
use lantern_tools::registry::Registry;
use std::sync::Arc;

fn ctx_for(target: &str, tag: &str) -> ToolCtx {
    let mut config = Config::load().unwrap();
    config.paths = lantern_core::config::Paths::new(
        std::env::temp_dir().join(format!("lantern-strike-{tag}-{}", std::process::id())),
    );
    config.paths.ensure().unwrap();
    let db = Arc::new(lantern_core::storage::Db::open(&config.paths.db()).unwrap());
    let budget = Arc::new(Budget::new(config.data_cap_bytes, 0));
    let scope = Arc::new(Scope::parse(target).unwrap());
    let flow = format!("flw_strike_{tag}");
    db.create_flow(&flow, target, target, &serde_json::json!({})).unwrap();
    ToolCtx::new(Arc::new(config), db, budget, scope, Some(flow), true).unwrap()
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: direct_strike <tool> <json-input>");
        std::process::exit(2);
    }
    let tool_name = args[1].clone();
    let input: serde_json::Value = if args.len() > 2 {
        serde_json::from_str(&args[2]).unwrap_or_else(|e| {
            eprintln!("bad json: {e}");
            std::process::exit(2);
        })
    } else {
        serde_json::json!({})
    };
    let scope_target = std::env::var("LANTERN_STRIKE_SCOPE").unwrap_or_else(|_| "finbank.bi".into());
    let ctx = ctx_for(&scope_target, &tool_name);
    let cfg = Config::load().unwrap();
    let reg = Registry::new(&cfg).unwrap();
    let tool = reg
        .get(&tool_name)
        .unwrap_or_else(|| {
            eprintln!("unknown tool {tool_name}");
            std::process::exit(2);
        });
    let out = tool.execute(input, &ctx).await.unwrap_or_else(|e| {
        eprintln!("tool error: {e:#}");
        std::process::exit(1);
    });
    println!("ok: {}", out.ok);
    println!("summary: {}", out.summary);
    println!("data: {}", serde_json::to_string_pretty(&out.data).unwrap());
    if !out.artifacts.is_empty() {
        println!("artifacts: {:?}", out.artifacts);
    }

}
