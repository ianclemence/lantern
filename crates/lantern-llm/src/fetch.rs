

use reqwest::Response;

pub async fn read_capped_text(mut resp: Response, cap: usize) -> String {
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let room = cap.saturating_sub(buf.len());
                if room == 0 {
                    break;
                }
                let take = chunk.len().min(room);
                buf.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

pub async fn read_sse_lines<F: FnMut(&str)>(
    mut resp: Response,
    cap: usize,
    on_line: &mut F,
) -> anyhow::Result<()> {
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut total = 0usize;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                total += chunk.len();
                if total > cap {
                    anyhow::bail!("streaming response exceeded {cap} bytes");
                }
                buf.extend_from_slice(&chunk);
                drain_lines(&mut buf, on_line);
            }
            Ok(None) => break,
            Err(e) => return Err(e.into()),
        }
    }
    if !buf.is_empty() {
        let tail = String::from_utf8_lossy(&buf).into_owned();
        on_line(tail.trim_end_matches(['\r', '\n']));
    }
    Ok(())
}

fn drain_lines<F: FnMut(&str)>(buf: &mut Vec<u8>, on_line: &mut F) {
    loop {
        let Some(pos) = buf.iter().position(|&b| b == b'\n') else {
            return;
        };
        let line: Vec<u8> = buf.drain(..=pos).collect();
        let text = String::from_utf8_lossy(&line);
        on_line(text.trim_end_matches(['\r', '\n']));
    }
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
        let text = read_capped_text(resp, 1_024).await;
        assert!(
            text.len() <= 1_024,
            "must never buffer past the cap: got {}",
            text.len()
        );
    }
}
