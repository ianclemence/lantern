

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use anyhow::{anyhow, Result};
use crate::tools::browser_cdp::{
    click_node, full_ax_tree, type_text, AxNode, CdpSession,
};
use serde_json::json;
use std::sync::Mutex;

static SESSION: Mutex<Option<CdpSession>> = Mutex::new(None);

fn take_session() -> anyhow::Result<Option<CdpSession>> {
    let mut g = SESSION.lock().unwrap_or_else(|e| e.into_inner());
    Ok(g.take())
}

fn store_session(s: CdpSession) {
    let mut g = SESSION.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(s);
}

async fn with_session<T>(
    ctx: &ToolCtx,
    f: impl AsyncFnOnce(&mut CdpSession) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let mut sess = match take_session()? {
        Some(s) => s,
        None => {
            CdpSession::launch_with_proxy("about:blank", ctx.current_proxy().as_deref()).await?
        }
    };
    let out = f(&mut sess).await;
    match out {
        Ok(v) => {
            store_session(sess);
            Ok(v)
        }
        Err(e) => {
            sess.shutdown().await;
            Err(e)
        }
    }
}

const INTERACTIVE_ROLES: &[&str] = &[
    "link",
    "button",
    "textbox",
    "searchbox",
    "combobox",
    "checkbox",
    "radio",
    "menuitem",
    "tab",
    "listbox",
    "option",
    "slider",
    "switch",
    "heading",
];

fn snapshot_text(nodes: &[AxNode]) -> (String, Vec<AxNode>) {
    let mut lines = Vec::new();
    let mut refs = Vec::new();
    let mut counter = 0usize;
    let mut open_depth = 0usize;
    for n in nodes {
        if n.ignored {
            continue;
        }
        if n.role.is_empty() {
            continue;
        }
        let interactive = INTERACTIVE_ROLES.contains(&n.role.as_str());
        let container = matches!(
            n.role.as_str(),
            "generic" | "group" | "navigation" | "main" | "form" | "list" | "region"
        );
        if !interactive && !container {
            continue;
        }
        if container && n.name.is_empty() && !interactive {
            continue;
        }
        counter += 1;
        let ref_id = format!("@e{}", counter);
        let label = if n.name.is_empty() {
            n.value.chars().take(60).collect::<String>()
        } else {
            n.name.chars().take(80).collect()
        };
        let mut line = format!("{ref_id} {} \"{label}\"", n.role);
        if !n.value.is_empty() && n.value != label {
            line.push_str(&format!(" value=\"{}\"", n.value.chars().take(60).collect::<String>()));
        }
        if n.focused {
            line.push_str(" [focused]");
        }
        lines.push(line);
        refs.push(AxNode {
            node_id: n.node_id,
            backend_dom_node_id: n.backend_dom_node_id,
            role: n.role.clone(),
            name: n.name.clone(),
            value: n.value.clone(),
            ignored: n.ignored,
            focused: n.focused,
            bounds: n.bounds,
        });
        let _ = &mut open_depth;
    }
    (lines.join("\n"), refs)
}

fn find_ref(refs: &[AxNode], target: &str) -> Result<AxNode> {
    let id = target
        .trim()
        .trim_start_matches('@')
        .trim_start_matches('e')
        .parse::<usize>()
        .map_err(|_| anyhow!("bad ref `{target}` — take a fresh browser_snapshot"))?;
    refs.get(id.saturating_sub(1))
        .cloned()
        .ok_or_else(|| anyhow!("ref {target} is stale — take a fresh browser_snapshot"))
}

pub struct BrowserOpen;

impl Tool for BrowserOpen {
    fn name(&self) -> &'static str {
        "browser_open"
    }
    fn description(&self) -> &'static str {
        "Open a page in Lantern's built-in headless browser (Chromium routed \
         through Tor SOCKS, no direct connections or local DNS) and return its \
         accessibility snapshot with element refs (@e1, @e2, ...). Reuse the \
         refs with browser_click / browser_type; take a fresh snapshot after \
         navigation or DOM changes. The browser session persists between \
         calls until browser_close."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "http(s) URL to open; reuses the running session when one exists"}
            },
            "required": ["url"]
        })
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let url = super::str_field(&input, "url")?;
            ctx.check_scope(&url)?;
            ctx.note_network_op()?;
            if let Some(old) = take_session()? {
                old.shutdown().await;
            }
            let mut sess = CdpSession::launch_with_proxy(&url, ctx.current_proxy().as_deref()).await?;
            let title = sess.evaluate("document.title").await.unwrap_or_default();
            let final_url = sess
                .evaluate("location.href")
                .await
                .unwrap_or_else(|_| url.to_string());
            let nodes = full_ax_tree(&mut sess).await?;
            let (text, _refs) = snapshot_text(&nodes);
            store_session(sess);
            Ok(ToolOutput::ok(
                format!("opened {final_url} — {title}"),
                json!({"url": final_url, "title": title, "snapshot": text}),
            ))
        })
    }
}

pub struct BrowserSnapshot;

impl Tool for BrowserSnapshot {
    fn name(&self) -> &'static str {
        "browser_snapshot"
    }
    fn description(&self) -> &'static str {
        "Read the current page as an accessibility tree with element refs \
         (@e1, @e2, ...): interactive elements (links, buttons, inputs, \
         headings) with names, values and focus state. Act on refs with \
         browser_click / browser_type. Take a fresh snapshot after any \
         navigation or click."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({"type": "object", "properties": {}})
    }
    fn execute<'a>(
        &'a self,
        _input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            with_session(ctx, async |sess: &mut CdpSession| {
                let url = sess.evaluate("location.href").await.unwrap_or_default();
                let title = sess.evaluate("document.title").await.unwrap_or_default();
                let nodes = full_ax_tree(sess).await?;
                let (text, n) = snapshot_text(&nodes);
                let refs = n.len();
                Ok(ToolOutput::ok(
                    format!("{url} — {title} ({refs} elements)"),
                    json!({"url": url, "title": title, "elements": refs, "snapshot": text}),
                ))
            })
            .await
        })
    }
}

pub struct BrowserClick;

impl Tool for BrowserClick {
    fn name(&self) -> &'static str {
        "browser_click"
    }
    fn description(&self) -> &'static str {
        "Click an element by ref from the last browser_snapshot (@e1, ...). \
         Fails instead of pretending when the element is hidden or has no \
         on-screen bounds. Take a fresh snapshot afterwards."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {"ref": {"type": "string", "description": "element ref, e.g. @e3"}},
            "required": ["ref"]
        })
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let target = super::str_field(&input, "ref")?;
            with_session(ctx, async |sess: &mut CdpSession| {
                let nodes = full_ax_tree(sess).await?;
                let (text, refs) = snapshot_text(&nodes);
                let node = find_ref(&refs, &target)?;
                let label = node.name.clone();
                click_node(sess, &node).await?;
                let url = sess.evaluate("location.href").await.unwrap_or_default();
                let _ = text;
                Ok(ToolOutput::ok(
                    format!("clicked {target} \"{label}\" — now at {url}"),
                    json!({"clicked": target, "url": url}),
                ))
            })
            .await
        })
    }
}

pub struct BrowserType;

impl Tool for BrowserType {
    fn name(&self) -> &'static str {
        "browser_type"
    }
    fn description(&self) -> &'static str {
        "Type text into an input element by ref (clicks it first, then types \
         character events; submit=true presses Enter and waits for \
         navigation). Take a fresh snapshot to verify the result."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "ref": {"type": "string", "description": "element ref, e.g. @e2"},
                "text": {"type": "string"},
                "submit": {"type": "boolean", "description": "press Enter after typing, default false"}
            },
            "required": ["ref", "text"]
        })
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let target = super::str_field(&input, "ref")?;
            let text = super::str_field(&input, "text")?;
            let submit = input.get("submit").and_then(|v| v.as_bool()).unwrap_or(false);
            with_session(ctx, async |sess: &mut CdpSession| {
                let nodes = full_ax_tree(sess).await?;
                let (_text, refs) = snapshot_text(&nodes);
                let node = find_ref(&refs, &target)?;
                let label = node.name.clone();
                type_text(sess, &node, &text, submit).await?;
                let url = sess.evaluate("location.href").await.unwrap_or_default();
                Ok(ToolOutput::ok(
                    format!("typed into {target} \"{label}\"{} — now at {url}",
                        if submit { " + Enter" } else { "" }),
                    json!({"typed": target, "url": url}),
                ))
            })
            .await
        })
    }
}

pub struct BrowserEval;

impl Tool for BrowserEval {
    fn name(&self) -> &'static str {
        "browser_eval"
    }
    fn description(&self) -> &'static str {
        "Run JavaScript in the page and get the stringified result. Use for \
         inspection the snapshot cannot express: reading element attributes, \
         computed styles, localStorage/sessionStorage, page variable state. \
         Read-only discipline: this runs in the page's origin only."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {"expression": {"type": "string", "description": "JavaScript to evaluate"}},
            "required": ["expression"]
        })
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let expression = super::str_field(&input, "expression")?;
            with_session(ctx, async |sess: &mut CdpSession| {
                let value = sess.evaluate(&expression).await?;
                Ok(ToolOutput::ok(
                    format!("evaluate → {}", value.chars().take(80).collect::<String>()),
                    json!({"result": value.chars().take(4000).collect::<String>()}),
                ))
            })
            .await
        })
    }
}

pub struct BrowserScreenshot;

impl Tool for BrowserScreenshot {
    fn name(&self) -> &'static str {
        "browser_screenshot"
    }
    fn description(&self) -> &'static str {
        "Capture a PNG screenshot of the current page into Lantern's \
         artifacts directory and return its path (evidence for the record)."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({"type": "object", "properties": {}})
    }
    fn execute<'a>(
        &'a self,
        _input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            with_session(ctx, async |sess: &mut CdpSession| {
                let png = sess.screenshot_png().await?;
                let dir = ctx.artifact_dir();
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let path = dir.join(format!("browser_{stamp}.png"));
                std::fs::write(&path, &png)?;
                Ok(ToolOutput::ok(
                    format!("screenshot saved: {}", path.display()),
                    json!({"path": path.display().to_string(), "bytes": png.len()}),
                ))
            })
            .await
        })
    }
}

pub struct BrowserGet;

impl Tool for BrowserGet {
    fn name(&self) -> &'static str {
        "browser_get"
    }
    fn description(&self) -> &'static str {
        "Read browser state without touching the page: url, title, or \
         cookies (name + value pairs of the current session)."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "what": {"type": "string", "description": "one of: url, title, cookies"}
            },
            "required": ["what"]
        })
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let what = super::str_field(&input, "what")?;
            with_session(ctx, async |sess: &mut CdpSession| {
                match what.as_str() {
                    "url" => {
                        let url = sess.evaluate("location.href").await?;
                        Ok(ToolOutput::ok(url.clone(), json!({"url": url})))
                    }
                    "title" => {
                        let t = sess.evaluate("document.title").await?;
                        Ok(ToolOutput::ok(t.clone(), json!({"title": t})))
                    }
                    "cookies" => {
                        let c = sess.cookies().await?;
                        let list = c
                            .get("cookies")
                            .cloned()
                            .unwrap_or(json!([]));
                        let n = list.as_array().map(|a| a.len()).unwrap_or(0);
                        Ok(ToolOutput::ok(
                            format!("{n} cookie(s)"),
                            json!({"cookies": list}),
                        ))
                    }
                    other => Err(anyhow!("unknown browser_get target `{other}` (url|title|cookies)")),
                }
            })
            .await
        })
    }
}

pub struct BrowserClose;

impl Tool for BrowserClose {
    fn name(&self) -> &'static str {
        "browser_close"
    }
    fn description(&self) -> &'static str {
        "Close Lantern's browser session and free the chromium process. \
         Safe to call when nothing is open."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({"type": "object", "properties": {}})
    }
    fn execute<'a>(
        &'a self,
        _input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            if let Some(s) = take_session()? {
                s.shutdown().await;
                Ok(ToolOutput::ok("browser closed", json!({"closed": true})))
            } else {
                Ok(ToolOutput::ok("no browser session", json!({"closed": false})))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::browser_cdp::{base64_decode, guard_url, tor_socks_endpoint};

    fn ax(role: &str, name: &str, bounds: Option<(f64, f64, f64, f64)>) -> AxNode {
        AxNode {
            node_id: 1,
            backend_dom_node_id: 7,
            role: role.into(),
            name: name.into(),
            value: String::new(),
            ignored: false,
            focused: false,
            bounds,
        }
    }

    #[test]
    fn snapshot_assigns_refs_to_interactive_and_named_containers() {
        let nodes = vec![
            ax("generic", "", None),
            ax("heading", "Welcome", Some((0.0, 0.0, 100.0, 20.0))),
            ax("link", "Login", Some((10.0, 30.0, 60.0, 20.0))),
            ax("textbox", "Username", Some((10.0, 60.0, 200.0, 24.0))),
            ax("generic", "", None),
        ];
        let (text, refs) = snapshot_text(&nodes);
        assert!(text.contains("@e1 heading"));
        assert!(text.contains("@e2 link \"Login\""));
        assert!(text.contains("@e3 textbox"));
        assert_eq!(refs.len(), 3, "ignored empty generics skipped");
    }

    #[test]
    fn ref_lookup_is_stable_and_errors_are_actionable() {
        let nodes = vec![ax("link", "Login", Some((10.0, 30.0, 60.0, 20.0)))];
        let (text, refs) = snapshot_text(&nodes);
        assert!(text.contains("@e1"));
        let hit = find_ref(&refs, "@e1").unwrap();
        assert_eq!(hit.name, "Login");
        let err = find_ref(&refs, "@e5").unwrap_err().to_string();
        assert!(err.contains("stale") || err.contains("fresh"), "{err}");
    }

    #[test]
    fn url_guard_rejects_non_http_schemes() {
        assert!(guard_url("https://x.example").is_ok());
        assert!(guard_url("about:blank").is_ok());
        assert!(guard_url("file:///etc/passwd").is_err());
        assert!(guard_url("javascript:alert(1)").is_err());
    }

    #[test]
    fn tor_socks_endpoint_parses_defaults_and_rejects_bad_values() {
        assert_eq!(
            tor_socks_endpoint("127.0.0.1:9050").unwrap(),
            ("127.0.0.1".to_string(), 9050)
        );
        assert_eq!(
            tor_socks_endpoint("socks5://127.0.0.1:9150").unwrap(),
            ("127.0.0.1".to_string(), 9150)
        );
        assert!(tor_socks_endpoint("127.0.0.1").is_err());
        assert!(tor_socks_endpoint(":9050").is_err());
        assert!(tor_socks_endpoint("127.0.0.1:notaport").is_err());
    }

    #[test]
    fn base64_decode_round_trips_png_header() {
        let png = vec![0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        const T: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut enc = String::new();
        for chunk in png.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            enc.push(T.chars().nth((b[0] >> 2) as usize).unwrap());
            enc.push(T.chars().nth((((b[0] & 3) << 4) | (b[1] >> 4)) as usize).unwrap());
            if chunk.len() > 1 {
                enc.push(T.chars().nth((((b[1] & 15) << 2) | (b[2] >> 6)) as usize).unwrap());
            }
            if chunk.len() > 2 {
                enc.push(T.chars().nth((b[2] & 63) as usize).unwrap());
            }
        }
        assert_eq!(base64_decode(&enc), png);
    }
}
