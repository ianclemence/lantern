//! Bounded same-scope crawl for route, parameter, JavaScript, and API mapping.
//!
//! One GET per discovered page, capped by `max_pages` and `depth`, with a
//! short delay between requests. Every page is captured as evidence. Links to
//! out-of-scope hosts are reported but never fetched.

use crate::ctx::ToolCtx;
use crate::registry::{Tool, ToolOutput};
use scraper::{Html, Selector};
use serde_json::{json, Value};
use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

const MAX_PAGES: usize = 25;
const MAX_LIST: usize = 500;
const API_HINTS: &[&str] = &[
    "/api",
    "/graphql",
    "/rest",
    "/swagger",
    "/openapi",
    "/v1",
    "/v2",
    "/v3",
    "/oauth",
    "/saml",
    "/auth",
    "/login",
    "/admin",
    "/.well-known",
];

pub struct WebCrawl;

impl Tool for WebCrawl {
    fn name(&self) -> &'static str {
        "web_crawl"
    }

    fn description(&self) -> &'static str {
        "Crawl one in-scope page and map routes, links, scripts, forms, query \
         parameters, source maps, and API candidates. Read-only GET requests; \
         bounded by depth and page count."
    }

    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "seed URL or bare host, must be in scope"},
                "depth": {"type": "integer", "description": "link-following depth, 1-2, default 1"},
                "max_pages": {"type": "integer", "description": "page cap, 1-25, default 10"},
                "max_body": {"type": "integer", "description": "body cap in bytes, default 64 KiB, max 512 KiB"}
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
            let seed = super::http_probe::normalize_target(&super::str_field(&input, "url")?);
            let seed_url = reqwest::Url::parse(&seed)
                .map_err(|e| anyhow::anyhow!("invalid URL `{seed}`: {e}"))?;
            let seed_host = seed_url.host_str().unwrap_or("").to_string();
            ctx.check_scope(&seed_host)?;

            let depth = super::opt_u64(&input, "depth", 1).clamp(1, 2) as usize;
            let max_pages =
                super::opt_u64(&input, "max_pages", 10).clamp(1, MAX_PAGES as u64) as usize;
            let max_body = super::opt_u64(&input, "max_body", 64 * 1024).min(512 * 1024) as usize;

            let mut queue: VecDeque<(reqwest::Url, usize)> = VecDeque::new();
            queue.push_back((seed_url, 0));
            let mut seen = BTreeSet::new();
            let mut pages: Vec<Value> = Vec::new();
            let mut urls = BTreeSet::new();
            let mut external = BTreeSet::new();
            let mut scripts = BTreeSet::new();
            let mut source_maps = BTreeSet::new();
            let mut forms: Vec<Value> = Vec::new();
            let mut parameters = BTreeSet::new();
            let mut api_candidates = BTreeSet::new();
            let mut errors: Vec<String> = Vec::new();

            while let Some((url, level)) = queue.pop_front() {
                if pages.len() >= max_pages {
                    break;
                }
                let key = url.to_string();
                if !seen.insert(key.clone()) {
                    continue;
                }
                let Some(host) = url.host_str() else {
                    continue;
                };
                if ctx.check_scope(host).is_err() {
                    external.insert(key);
                    continue;
                }

                let started = Instant::now();
                let response = match ctx.http.get(url.clone()).send().await {
                    Ok(r) => r,
                    Err(e) => {
                        if errors.len() < 50 {
                            errors.push(format!("{key}: {e}"));
                        }
                        continue;
                    }
                };
                let status = response.status();
                let final_url = response.url().to_string();
                let headers = response.headers().clone();
                let content_type = headers
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let (body, truncated) = crate::fetch::read_capped_text(response, max_body).await;
                let title = body
                    .split("<title>")
                    .nth(1)
                    .and_then(|s| s.split("</title>").next())
                    .map(|s| s.trim().chars().take(120).collect::<String>())
                    .unwrap_or_default();
                let traffic_id = ctx
                    .capture_http(
                        "web_crawl",
                        "GET",
                        &key,
                        json!({}),
                        "",
                        i64::from(status.as_u16()),
                        super::headers_json(&headers),
                        &body,
                        &content_type,
                        truncated,
                    )
                    .ok()
                    .flatten();
                pages.push(json!({
                    "url": key,
                    "final_url": final_url,
                    "status": status.as_u16(),
                    "title": title,
                    "content_type": content_type,
                    "bytes": body.len(),
                    "truncated": truncated,
                    "duration_ms": started.elapsed().as_millis() as u64,
                    "traffic_id": traffic_id,
                }));

                for (name, _) in url.query_pairs() {
                    if !name.is_empty() {
                        parameters.insert(name.to_string());
                    }
                }
                if !content_type.to_ascii_lowercase().contains("html") {
                    continue;
                }

                // `scraper::Html` is not Send; finish all DOM work before the
                // rate-limit await so the tool future stays Send.
                {
                    let document = Html::parse_document(&body);
                    let base = response_base(&document, &url);
                    let link_sel = selector("a[href], area[href], link[href]");
                    for element in document.select(&link_sel) {
                        let Some(href) = element.value().attr("href") else {
                            continue;
                        };
                        if let Some(next) = resolve(&base, href) {
                            add_candidate(
                                ctx,
                                &next,
                                level,
                                depth,
                                &mut queue,
                                &mut urls,
                                &mut external,
                                &mut api_candidates,
                            );
                        }
                    }
                    let script_sel = selector("script[src]");
                    for element in document.select(&script_sel) {
                        let Some(src) = element.value().attr("src") else {
                            continue;
                        };
                        if let Some(next) = resolve(&base, src) {
                            scripts.insert(next.to_string());
                            if next.path().ends_with(".map") {
                                source_maps.insert(next.to_string());
                            }
                            add_api_hint(next.as_str(), &mut api_candidates);
                        }
                    }
                    if let Some(hint) = inline_source_map(&body) {
                        if let Some(next) = resolve(&base, &hint) {
                            source_maps.insert(next.to_string());
                        }
                    }
                    let form_sel = selector("form");
                    let input_sel = selector("input[name], select[name], textarea[name]");
                    for form in document.select(&form_sel) {
                        let action = form
                            .value()
                            .attr("action")
                            .and_then(|a| resolve(&base, a))
                            .map(|u| u.to_string())
                            .unwrap_or_else(|| base.to_string());
                        let method = form.value().attr("method").unwrap_or("GET").to_uppercase();
                        let inputs: Vec<String> = form
                            .select(&input_sel)
                            .filter_map(|i| i.value().attr("name").map(str::to_string))
                            .collect();
                        for name in &inputs {
                            parameters.insert(name.clone());
                        }
                        if forms.len() < MAX_LIST {
                            forms.push(
                                json!({"action": action, "method": method, "inputs": inputs}),
                            );
                        }
                    }
                }
                if level < depth {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }

            let summary = format!(
                "crawled {} page(s): {} in-scope URL(s), {} external, {} script(s), \
                 {} source map(s), {} form(s), {} parameter(s), {} API candidate(s)",
                pages.len(),
                urls.len(),
                external.len(),
                scripts.len(),
                source_maps.len(),
                forms.len(),
                parameters.len(),
                api_candidates.len()
            );
            Ok(ToolOutput::ok(
                summary,
                json!({
                    "seed": seed,
                    "pages": pages,
                    "urls": limit(urls),
                    "external": limit(external),
                    "scripts": limit(scripts),
                    "source_maps": limit(source_maps),
                    "forms": forms,
                    "parameters": limit(parameters),
                    "api_candidates": limit(api_candidates),
                    "errors": errors,
                }),
            ))
        })
    }
}

fn selector(css: &str) -> Selector {
    Selector::parse(css).expect("static selector is valid")
}

fn resolve(base: &reqwest::Url, raw: &str) -> Option<reqwest::Url> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.starts_with('#')
        || raw.starts_with("mailto:")
        || raw.starts_with("tel:")
        || raw.starts_with("javascript:")
        || raw.starts_with("data:")
    {
        return None;
    }
    let mut url = base.join(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    url.set_fragment(None);
    Some(url)
}

fn response_base(document: &Html, base: &reqwest::Url) -> reqwest::Url {
    document
        .select(&selector("base[href]"))
        .next()
        .and_then(|b| b.value().attr("href"))
        .and_then(|href| base.join(href).ok())
        .unwrap_or_else(|| base.clone())
}

#[allow(clippy::too_many_arguments)]
fn add_candidate(
    ctx: &ToolCtx,
    url: &reqwest::Url,
    level: usize,
    depth: usize,
    queue: &mut VecDeque<(reqwest::Url, usize)>,
    urls: &mut BTreeSet<String>,
    external: &mut BTreeSet<String>,
    api_candidates: &mut BTreeSet<String>,
) {
    let key = url.to_string();
    add_api_hint(&key, api_candidates);
    let Some(host) = url.host_str() else {
        return;
    };
    if ctx.check_scope(host).is_err() {
        external.insert(key);
        return;
    }
    urls.insert(key);
    if level < depth {
        queue.push_back((url.clone(), level + 1));
    }
}

fn add_api_hint(url: &str, out: &mut BTreeSet<String>) {
    let lower = url.to_ascii_lowercase();
    if API_HINTS.iter().any(|hint| lower.contains(hint)) {
        out.insert(url.to_string());
    }
}

fn inline_source_map(body: &str) -> Option<String> {
    body.lines()
        .rev()
        .find_map(|line| line.split("sourceMappingURL=").nth(1))
        .map(|s| s.trim().trim_end_matches("*/").trim().to_string())
}

fn limit(set: BTreeSet<String>) -> Vec<String> {
    set.into_iter().take(MAX_LIST).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::test_ctx;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn maps_links_scripts_forms_parameters_and_external_hosts() {
        let page = r#"<html><head><title>Home</title><script src="/app.js"></script></head>
            <body>
              <a href="/admin">Admin</a>
              <a href="https://external.test/x">External</a>
              <form action="/login" method="POST"><input name="user"><input name="pass"></form>
            </body></html>"#;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = if path == "/" {
                    page.to_string()
                } else {
                    "<html><head><title>Admin</title></head><body>admin</body></html>".to_string()
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(response.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
                seen.push(request);
            }
            seen
        });
        let out = WebCrawl
            .execute(
                json!({
                    "url": format!("http://{addr}/"),
                    "depth": 1,
                    "max_pages": 5
                }),
                &test_ctx(),
            )
            .await
            .unwrap();
        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        let urls = out.data["urls"].as_array().unwrap();
        assert!(urls.iter().any(|u| u.as_str().unwrap().ends_with("/admin")));
        let scripts = out.data["scripts"].as_array().unwrap();
        assert!(scripts
            .iter()
            .any(|u| u.as_str().unwrap().ends_with("/app.js")));
        let external = out.data["external"].as_array().unwrap();
        assert!(external
            .iter()
            .any(|u| u.as_str().unwrap().contains("external.test")));
        let forms = out.data["forms"].as_array().unwrap();
        assert_eq!(forms[0]["method"], "POST");
        assert!(forms[0]["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i.as_str() == Some("user")));
        let params = out.data["parameters"].as_array().unwrap();
        assert!(params.iter().any(|p| p.as_str() == Some("user")));
        assert_eq!(out.data["pages"].as_array().unwrap().len(), 2);
    }
}
