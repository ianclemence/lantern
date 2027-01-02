

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use anyhow::{anyhow, Result};
use crate::tools::browser_cdp::{
    click_node, full_ax_tree, type_text, AxNode, CdpSession, LaunchOptions,
};
use serde_json::{json, Value};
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
        "Open a page in Lantern's Chromium browser with headed/Xvfb support, WebGL enabled, \
         persistent profile, per-open proxy override, custom UA, locale, timezone and cookie \
         import. Returns an accessibility snapshot with refs (@e1, @e2, ...)."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "http(s) URL to open"},
                "proxy": {"type": "string", "description": "per-open proxy URL, or 'direct'; defaults to configured Tor/proxy"},
                "headed": {"type": "boolean", "description": "run headed (Xvfb DISPLAY), default false (new headless)"},
                "profile": {"type": "string", "description": "persistent user-data directory"},
                "user_agent": {"type": "string", "description": "custom User-Agent"},
                "locale": {"type": "string", "description": "e.g. en-US or sw-TZ"},
                "timezone": {"type": "string", "description": "e.g. Africa/Dar_es_Salaam"},
                "cookies": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "cookies to import via Network.setCookie: [{name,value,domain,path,secure,httpOnly}]"
                },
                "width": {"type": "integer", "description": "viewport width, default 1440"},
                "height": {"type": "integer", "description": "viewport height, default 900"}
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
            let raw_url = super::str_field(&input, "url")?;
            let url = ctx.substitute_secrets(&raw_url);
            ctx.check_scope(&url)?;
            ctx.note_network_op()?;
            if let Some(old) = take_session()? {
                old.shutdown().await;
            }
            let host = reqwest::Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_default();
            let proxy = match super::opt_str_field(&input, "proxy") {
                Some(value) => Some(value),
                None => ctx
                    .proxy_for_host(&host)
                    .or_else(|| ctx.current_proxy())
                    .or_else(|| Some("socks5h://127.0.0.1:9050".to_string())),
            }
            .map(|p| ctx.substitute_secrets(&p));
            let options = LaunchOptions {
                proxy,
                headed: input.get("headed").and_then(|v| v.as_bool()).unwrap_or(false),
                profile_dir: super::opt_str_field(&input, "profile"),
                user_agent: super::opt_str_field(&input, "user_agent"),
                locale: super::opt_str_field(&input, "locale"),
                timezone: super::opt_str_field(&input, "timezone"),
                cookies: input
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default(),
                width: super::opt_u64(&input, "width", 1440) as u32,
                height: super::opt_u64(&input, "height", 900) as u32,
            };
            let mut sess = CdpSession::launch_with_options(&url, options).await?;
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
            let text = ctx.substitute_secrets(&super::str_field(&input, "text")?);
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
            let expression = ctx.substitute_secrets(&super::str_field(&input, "expression")?);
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
                let ocr = std::process::Command::new("tesseract")
                    .arg(&path)
                    .arg("stdout")
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();
                Ok(ToolOutput::ok(
                    format!(
                        "screenshot saved: {}{}",
                        path.display(),
                        if ocr.is_empty() { String::new() } else { " (OCR text captured)".to_string() }
                    ),
                    json!({
                        "path": path.display().to_string(),
                        "bytes": png.len(),
                        "ocr": !ocr.is_empty(),
                        "ocr_text": ocr,
                    }),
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

pub struct BrowserSelect;

impl Tool for BrowserSelect {
    fn name(&self) -> &'static str {
        "browser_select"
    }
    fn description(&self) -> &'static str {
        "Query the live DOM by CSS selector and return matching elements (tag, id, classes, \
         text, href, value, visible bounds). Read-only inspection."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "selector": {"type": "string", "description": "CSS selector"},
                "limit": {"type": "integer", "description": "default 20"}
            },
            "required": ["selector"]
        })
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let selector = super::str_field(&input, "selector")?;
            let limit = super::opt_u64(&input, "limit", 20).clamp(1, 100);
            with_session(ctx, async |sess: &mut CdpSession| {
                let selector_json = serde_json::to_string(&selector)?;
                let expr = format!(
                    "JSON.stringify(Array.from(document.querySelectorAll({selector_json})).slice(0,{limit}).map(e=>{{const r=e.getBoundingClientRect();return {{tag:e.tagName,id:e.id,className:e.className,text:(e.innerText||e.value||'').trim().slice(0,400),href:e.href||null,value:e.value||null,visible:r.width>0&&r.height>0,x:r.x,y:r.y,width:r.width,height:r.height}}}}))"
                );
                let value = sess.evaluate(&expr).await?;
                let items: serde_json::Value =
                    serde_json::from_str(&value).unwrap_or_else(|_| json!([]));
                let n = items.as_array().map(|a| a.len()).unwrap_or(0);
                Ok(ToolOutput::ok(
                    format!("{n} element(s) matched {selector}"),
                    json!({"selector": selector, "count": n, "elements": items}),
                ))
            })
            .await
        })
    }
}

pub struct BrowserWait;

impl Tool for BrowserWait {
    fn name(&self) -> &'static str {
        "browser_wait"
    }
    fn description(&self) -> &'static str {
        "Wait for a CSS selector to appear, an expression to become truthy, or a fixed duration."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "selector": {"type": "string"},
                "expression": {"type": "string"},
                "timeout_ms": {"type": "integer", "description": "default 10000"},
                "poll_ms": {"type": "integer", "description": "default 250"}
            }
        })
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let timeout = super::opt_u64(&input, "timeout_ms", 10_000).clamp(50, 120_000);
            let poll = super::opt_u64(&input, "poll_ms", 250).clamp(50, 5_000);
            let selector = super::opt_str_field(&input, "selector");
            let expression = super::opt_str_field(&input, "expression");
            let started = std::time::Instant::now();
            with_session(ctx, async |sess: &mut CdpSession| {
                loop {
                    let expr = if let Some(sel) = &selector {
                        format!("!!document.querySelector({})", serde_json::to_string(sel)?)
                    } else if let Some(exp) = &expression {
                        exp.clone()
                    } else {
                        "true".to_string()
                    };
                    let value = sess.evaluate(&expr).await.unwrap_or_default();
                    let ready = matches!(value.as_str(), "true" | "1") || value == "true";
                    if ready || started.elapsed().as_millis() as u64 >= timeout {
                        return Ok(ToolOutput::ok(
                            format!(
                                "wait {} after {} ms (value={})",
                                if ready { "satisfied" } else { "timed out" },
                                started.elapsed().as_millis(),
                                value
                            ),
                            json!({
                                "ready": ready,
                                "value": value,
                                "elapsed_ms": started.elapsed().as_millis() as u64,
                            }),
                        ));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(poll)).await;
                }
            })
            .await
        })
    }
}

pub struct BrowserFrames;

impl Tool for BrowserFrames {
    fn name(&self) -> &'static str {
        "browser_frames"
    }
    fn description(&self) -> &'static str {
        "List frames, network requests/responses, local/session storage, or the page HTML."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "what": {
                    "type": "string",
                    "enum": ["frames", "requests", "responses", "local_storage", "session_storage", "html"],
                    "description": "default frames"
                },
                "max": {"type": "integer", "description": "default 100"},
                "filter": {"type": "string", "description": "substring filter for URLs"}
            }
        })
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let what = input
                .get("what")
                .and_then(|v| v.as_str())
                .unwrap_or("frames");
            let max = super::opt_u64(&input, "max", 100).clamp(1, 1000) as usize;
            let filter = super::opt_str_field(&input, "filter").unwrap_or_default().to_ascii_lowercase();
            with_session(ctx, async |sess: &mut CdpSession| {
                match what {
                    "frames" => {
                        let tree = sess.send("Page.getFrameTree", json!({})).await?;
                        let mut out = Vec::new();
                        fn walk(frame: &serde_json::Value, depth: usize, out: &mut Vec<serde_json::Value>) {
                            if let Some(f) = frame.get("frame") {
                                out.push(json!({
                                    "depth": depth,
                                    "id": f.get("id"),
                                    "name": f.get("name"),
                                    "url": f.get("url"),
                                    "mimeType": f.get("mimeType"),
                                }));
                            }
                            if let Some(children) = frame.get("childFrames").and_then(|c| c.as_array()) {
                                for child in children {
                                    walk(child, depth + 1, out);
                                }
                            }
                        }
                        walk(&tree, 0, &mut out);
                        out.truncate(max);
                        let n = out.len();
                        Ok(ToolOutput::ok(format!("{n} frame(s)"), json!({"frames": out})))
                    }
                    "requests" | "responses" => {
                        let want_req = what == "requests";
                        let events = sess.events();
                        let mut out = Vec::new();
                        for ev in events.iter().rev() {
                            let method = ev.get("method").and_then(|m| m.as_str()).unwrap_or("");
                            if want_req && method != "Network.requestWillBeSent" {
                                continue;
                            }
                            if !want_req && method != "Network.responseReceived" {
                                continue;
                            }
                            let p = ev.get("params").cloned().unwrap_or(Value::Null);
                            let url = p
                                .get("request")
                                .and_then(|r| r.get("url"))
                                .or_else(|| p.pointer("/response/url"))
                                .and_then(|u| u.as_str())
                                .unwrap_or("");
                            if !filter.is_empty() && !url.to_ascii_lowercase().contains(&filter) {
                                continue;
                            }
                            if want_req {
                                out.push(json!({
                                    "id": p.get("requestId"),
                                    "url": url,
                                    "method": p.pointer("/request/method"),
                                    "headers": p.pointer("/request/headers"),
                                    "postData": p.pointer("/request/postData"),
                                }));
                            } else {
                                out.push(json!({
                                    "id": p.get("requestId"),
                                    "url": url,
                                    "status": p.pointer("/response/status"),
                                    "mimeType": p.pointer("/response/mimeType"),
                                    "headers": p.pointer("/response/headers"),
                                }));
                            }
                            if out.len() >= max {
                                break;
                            }
                        }
                        let n = out.len();
                        Ok(ToolOutput::ok(format!("{n} {what}"), json!({what: out})))
                    }
                    "local_storage" | "session_storage" => {
                        let storage = if what == "local_storage" { "localStorage" } else { "sessionStorage" };
                        let expr = format!("JSON.stringify(Object.fromEntries(Object.entries({storage})))");
                        let value = sess.evaluate(&expr).await?;
                        let parsed: serde_json::Value =
                            serde_json::from_str(&value).unwrap_or_else(|_| json!({}));
                        let n = parsed.as_object().map(|m| m.len()).unwrap_or(0);
                        Ok(ToolOutput::ok(
                            format!("{n} {what} key(s)"),
                            json!({ what: parsed, "raw": value }),
                        ))
                    }
                    "html" => {
                        let html = sess.evaluate("document.documentElement.outerHTML").await?;
                        let clipped: String = html.chars().take(max.saturating_mul(200)).collect();
                        Ok(ToolOutput::ok(
                            format!("html: {} char(s)", html.len()),
                            json!({"html": clipped, "length": html.len()}),
                        ))
                    }
                    other => Err(anyhow!("unknown browser_frames what `{other}`")),
                }
            })
            .await
        })
    }
}

pub struct BrowserTurnstile;

impl Tool for BrowserTurnstile {
    fn name(&self) -> &'static str {
        "browser_turnstile"
    }
    fn description(&self) -> &'static str {
        "Render/wait for a Turnstile or reCAPTCHA widget, detect error 600010, and read the \
         response token when the challenge succeeds."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "timeout_ms": {"type": "integer", "description": "default 20000"},
                "click": {"type": "boolean", "description": "try clicking the challenge checkbox/iframe, default true"}
            }
        })
    }
    fn execute<'a>(
        &'a self,
        input: serde_json::Value,
        ctx: &'a ToolCtx,
    ) -> crate::exec::BoxFutureTool<'a, anyhow::Result<ToolOutput>> {
        Box::pin(async move {
            let timeout = super::opt_u64(&input, "timeout_ms", 20_000).clamp(500, 120_000);
            let click = input.get("click").and_then(|v| v.as_bool()).unwrap_or(true);
            let started = std::time::Instant::now();
            with_session(ctx, async |sess: &mut CdpSession| {
                let expr = "(function(){const t=document.querySelector('[name=\"cf-turnstile-response\"]')||document.querySelector('[name=\"g-recaptcha-response\"]');const body=(document.body?document.body.innerText:'');const err=/600010|challenge error|turnstile/i.test(document.documentElement.outerHTML)||body.includes('600010');const widget=!!document.querySelector('.cf-turnstile,[data-sitekey],iframe[src*=\"challenges.cloudflare.com\"],iframe[src*=\"recaptcha\"]');return JSON.stringify({token:t?t.value:null,widget,error600010:/600010/.test(document.documentElement.outerHTML)||body.includes('600010'),bodyHint:body.slice(0,300)});})()";
                let mut last = json!({"token": null, "widget": false, "error600010": false});
                let mut clicked = false;
                loop {
                    let value = sess.evaluate(expr).await.unwrap_or_else(|_| "{}".to_string());
                    if let Ok(parsed) = serde_json::from_str::<Value>(&value) {
                        last = parsed;
                    }
                    let token = last.get("token").and_then(|v| v.as_str()).unwrap_or("");
                    let error = last.get("error600010").and_then(|v| v.as_bool()).unwrap_or(false);
                    if !token.is_empty() || error || started.elapsed().as_millis() as u64 >= timeout {
                        break;
                    }
                    if click && !clicked && started.elapsed().as_millis() > 1200 {
                        clicked = true;
                        let _ = sess
                            .evaluate("(function(){const el=document.querySelector('.cf-turnstile,#challenge-stage,input[type=checkbox]');if(el){el.click();return true;}return false;})()")
                            .await;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                }
                let token = last
                    .get("token")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let error600010 = last
                    .get("error600010")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let widget = last.get("widget").and_then(|v| v.as_bool()).unwrap_or(false);
                Ok(ToolOutput::ok(
                    format!(
                        "turnstile widget={} token={} 600010={}",
                        widget,
                        token.is_some(),
                        error600010
                    ),
                    json!({
                        "widget": widget,
                        "token": token,
                        "error_600010": error600010,
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                        "hint": last.get("bodyHint"),
                    }),
                ))
            })
            .await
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
