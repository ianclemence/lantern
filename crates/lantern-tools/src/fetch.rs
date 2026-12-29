

use reqwest::Response;

pub async fn read_capped_body(mut resp: Response, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut truncated = false;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let room = cap.saturating_sub(buf.len());
                if room == 0 {
                    truncated = true;
                    break;
                }
                let take = chunk.len().min(room);
                buf.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    truncated = true;
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    (buf, truncated)
}

pub async fn get(url: &str, cap: usize) -> anyhow::Result<Vec<u8>> {
    if !url.starts_with("https://api.github.com/") && !url.starts_with("https://github.com/") {
        anyhow::bail!("refusing to fetch provisioning asset from non-GitHub host");
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .connect_timeout(std::time::Duration::from_secs(20))
        .user_agent(concat!("lantern/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("fetching {url}: {e}"))?
        .error_for_status()
        .map_err(|e| anyhow::anyhow!("fetching {url}: {e}"))?;
    let (bytes, truncated) = read_capped_body(resp, cap).await;
    if truncated {
        anyhow::bail!("asset at {url} exceeds the {cap}-byte cap");
    }
    Ok(bytes)
}

pub async fn read_capped_text(resp: Response, cap: usize) -> (String, bool) {
    let (bytes, truncated) = read_capped_body(resp, cap).await;
    (String::from_utf8_lossy(&bytes).into_owned(), truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stays_under_cap_against_a_response_larger_than_it() {

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let big = vec![b'a'; 2_000_000]; 
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                big.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&big).await;
            let _ = sock.shutdown().await;
        });

        let client = reqwest::Client::new();
        let resp = client.get(format!("http://{addr}/")).send().await.unwrap();
        let (data, truncated) = read_capped_body(resp, 1_024).await;
        assert!(
            truncated,
            "a 2 MB body against a 1 KB cap must report truncation"
        );
        assert!(
            data.len() <= 1_024,
            "must never buffer past the cap: got {}",
            data.len()
        );
    }

    #[tokio::test]
    async fn a_body_smaller_than_the_cap_is_not_marked_truncated() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                )
                .await;
            let _ = sock.shutdown().await;
        });

        let client = reqwest::Client::new();
        let resp = client.get(format!("http://{addr}/")).send().await.unwrap();
        let (text, truncated) = read_capped_text(resp, 1_024).await;
        assert!(!truncated);
        assert_eq!(text, "hello");
    }

    async fn serve_body(body: Vec<u8>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 1024];
            let _ = sock.read(&mut req).await;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&body).await;
            let _ = sock.shutdown().await;
        });
        addr
    }

    #[tokio::test]
    async fn every_body_cap_pair_is_bounded() {
        let client = reqwest::Client::new();
        for size in [0usize, 1, 2, 1_023, 1_024, 1_025, 4_096, 65_536] {
            for cap in [0usize, 1, 2, 1_024, 2_048, 65_536] {
                let addr = serve_body(vec![b'a'; size]).await;
                let resp = client.get(format!("http://{addr}/")).send().await.unwrap();
                let (body, truncated) = read_capped_body(resp, cap).await;
                assert!(
                    body.len() <= cap,
                    "size {size} cap {cap}: buffered {} bytes",
                    body.len()
                );
                assert_eq!(
                    truncated,
                    size > cap,
                    "size {size} cap {cap}: truncation flag was {truncated}"
                );
            }
        }
    }
}
