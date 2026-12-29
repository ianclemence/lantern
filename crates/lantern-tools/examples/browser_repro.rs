use lantern_tools::tools::browser_cdp::CdpSession;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    eprintln!("launching about:blank...");
    let mut s = CdpSession::launch("about:blank").await?;
    eprintln!("launched ok");
    for i in 1..=3 {
        eprintln!("evaluate #{i}...");
        let v = s.evaluate("document.readyState").await?;
        eprintln!("  -> {v}");
    }
    eprintln!("navigating...");
    s.navigate("http://127.0.0.1:8000/").await?;
    eprintln!("navigated");
    let title = s.evaluate("document.title").await?;
    eprintln!("title: {title}");
    s.shutdown().await;
    Ok(())
}
