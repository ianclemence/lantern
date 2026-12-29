use futures::{SinkExt, StreamExt};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let url = std::fs::read_to_string("/tmp/opencode/ws2.txt")?.trim().to_string();
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await?;
    println!("connected");
    ws.send(Message::Text(
        serde_json::json!({"id":1,"method":"Runtime.enable","params":{}}).to_string().into(),
    )).await?;
    println!("sent");
    for i in 0..5 {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(m)) => match m? {
                Message::Text(t) => println!("[{i}] text: {}", &t[..t.len().min(120)]),
                other => println!("[{i}] other: {other:?}"),
            },
            Ok(None) => { println!("[{i}] stream end"); break; }
            Err(e) => println!("[{i}] timeout: {e}"),
        }
    }
    Ok(())
}
