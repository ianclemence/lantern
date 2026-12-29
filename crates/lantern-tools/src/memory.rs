

use lantern_core::storage::models::MemoryRow;
use lantern_core::storage::Db;
use lantern_llm::embed::Embedder;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const GLOBAL_SCOPE: &str = "global";

const NOTE_BUDGET: usize = 300;

const GUIDE_BUDGET: usize = 500;

pub struct Memory {
    db: Arc<Db>,
    scope_key: String,
    embedder: Arc<dyn Embedder>,
    
    embeddings_broken: AtomicBool,
}

impl Memory {
    pub fn new(db: Arc<Db>, scope_key: impl Into<String>, embedder: Arc<dyn Embedder>) -> Self {
        Self {
            db,
            scope_key: scope_key.into(),
            embedder,
            embeddings_broken: AtomicBool::new(false),
        }
    }

    pub fn scope_key(&self) -> &str {
        &self.scope_key
    }

    pub fn semantic(&self) -> bool {
        !self.embeddings_broken.load(Ordering::Relaxed) && self.embedder.dims() > 0
    }

    pub async fn remember(&self, kind: &str, text: &str) -> Option<i64> {
        self.remember_with(kind, text, 50, "").await
    }

    pub async fn remember_with(
        &self,
        kind: &str,
        text: &str,
        priority: i64,
        scene: &str,
    ) -> Option<i64> {
        self.remember_in(&self.scope_key, kind, text, priority, scene, NOTE_BUDGET)
            .await
    }

    pub async fn remember_global(&self, kind: &str, text: &str) -> Option<i64> {
        self.remember_global_with(kind, text, 70, "").await
    }

    pub async fn remember_global_with(
        &self,
        kind: &str,
        text: &str,
        priority: i64,
        scene: &str,
    ) -> Option<i64> {
        self.remember_in(GLOBAL_SCOPE, kind, text, priority, scene, GUIDE_BUDGET)
            .await
    }

    pub fn record_l0(&self, flow_id: Option<&str>, role: &str, text: &str) -> Option<i64> {
        let text = lantern_core::text_clip(text.trim(), 4_000);
        if text.is_empty() {
            return None;
        }
        self.db
            .memory_l0_add(&self.scope_key, flow_id, role, &text)
            .ok()
    }

    pub fn recall(&self, query: &str, limit: i64) -> Vec<MemoryRow> {
        self.db
            .memory_search(&self.scope_key, query, None, limit)
            .unwrap_or_default()
    }

    pub async fn recall_async(&self, query: &str, limit: i64) -> Vec<MemoryRow> {
        let vector = if self.semantic() {
            match self.embedder.embed(query).await {
                Ok(vec) => Some(vec),
                Err(e) => {
                    tracing::warn!(error = %e, "vector recall failed; keyword results only");
                    self.embeddings_broken.store(true, Ordering::Relaxed);
                    None
                }
            }
        } else {
            None
        };
        let rows = self
            .db
            .memory_search(&self.scope_key, query, vector.as_deref(), limit)
            .unwrap_or_default();
        for r in &rows {
            let _ = self.db.memory_touch(r.id);
        }
        rows
    }

    pub fn render(rows: &[MemoryRow]) -> String {
        let mut out = String::new();
        for r in rows {
            let line = format!("- [{}] {}", r.kind, r.text);
            if out.len() + line.len() > 4_000 {
                out.push_str("- …(memory window truncated; search for more)\n");
                break;
            }
            out.push_str(&line);
            out.push('\n');
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    async fn remember_in(
        &self,
        scope_key: &str,
        kind: &str,
        text: &str,
        priority: i64,
        scene: &str,
        budget: usize,
    ) -> Option<i64> {
        let text = lantern_core::text_clip(text.trim(), budget);
        if text.is_empty() {
            return None;
        }
        let kind = kind.trim();
        let kind = if kind.is_empty() { "note" } else { kind };
        let scene = scene.trim();
        let embedding = if self.semantic() {
            match self.embedder.embed(&text).await {
                Ok(v) if v.len() == self.embedder.dims() => Some(v),
                Ok(_) => None,
                Err(e) => {
                    tracing::warn!(error = %e, "embedding failed; falling back to keyword memory");
                    self.embeddings_broken.store(true, Ordering::Relaxed);
                    None
                }
            }
        } else {
            None
        };
        self.db
            .memory_add_full(
                scope_key,
                kind,
                &text,
                embedding.as_deref(),
                priority,
                scene,
                "",
                "{}",
            )
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lantern_llm::embed::{Embedder, NoEmbedder};
    use lantern_llm::provider::BoxFuture;
    use std::sync::atomic::AtomicUsize;

    fn db() -> Arc<Db> {
        let root = std::env::temp_dir().join(format!(
            "lantern-mem-{}-{}",
            std::process::id(),
            std::thread::current()
                .name()
                .unwrap_or("t")
                .replace("::", "_")
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = lantern_core::config::Config::load().unwrap();
        config.paths = lantern_core::config::Paths::new(root);
        config.paths.ensure().unwrap();
        Arc::new(Db::open(&config.paths.db()).unwrap())
    }

    #[tokio::test]
    async fn remembers_and_recalls_without_embeddings() {
        let db = db();
        let mem = Memory::new(db.clone(), "example.com", Arc::new(NoEmbedder));
        assert!(!mem.semantic(), "NoEmbedder must not claim semantics");
        let id = mem
            .remember("recon", "DNS: example.com A 93.184.216.34")
            .await;
        assert!(id.is_some());

        let rows = mem.recall_async("example.com", 5).await;
        assert_eq!(rows.len(), 1, "keyword search must find it");
        assert!(rows[0].text.contains("93.184.216.34"));

        let rendered = Memory::render(&rows);
        assert!(rendered.starts_with("- [recon]"));

        let other = Memory::new(db, "other.test", Arc::new(NoEmbedder));
        assert!(other.recall_async("example.com", 5).await.is_empty());
    }

    #[tokio::test]
    async fn guides_reach_every_later_engagement() {
        let db = db();
        let first = Memory::new(db.clone(), "example.com", Arc::new(NoEmbedder));
        let id = first
            .remember_global("guide", "sqlmap: send the login form with --forms")
            .await;
        assert!(id.is_some());

        assert!(first.remember("recon", "port 8080 open").await.is_some());
        let other = Memory::new(db.clone(), "other.test", Arc::new(NoEmbedder));
        let rows = other.recall_async("sqlmap", 5).await;
        assert_eq!(rows.len(), 1, "only the guide crosses engagements");
        assert_eq!(rows[0].scope, GLOBAL_SCOPE);
        assert!(other.recall_async("8080", 5).await.is_empty());

        assert_eq!(first.recall_async("8080", 5).await.len(), 1);
        assert_eq!(first.recall_async("sqlmap", 5).await.len(), 1);
    }

    struct FailingEmbedder {
        calls: AtomicUsize,
    }

    impl Embedder for FailingEmbedder {
        fn name(&self) -> &str {
            "failing"
        }
        fn dims(&self) -> usize {
            4
        }
        fn embed<'a>(&'a self, _text: &'a str) -> BoxFuture<'a, anyhow::Result<Vec<f32>>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::Relaxed);
                anyhow::bail!("embedding backend down")
            })
        }
    }

    #[tokio::test]
    async fn a_dead_embedder_falls_back_to_keywords_once() {
        let db = db();
        let embedder = Arc::new(FailingEmbedder {
            calls: AtomicUsize::new(0),
        });
        let mem = Memory::new(db, "example.com", embedder.clone());
        assert!(
            mem.semantic(),
            "the failing backend still declares dimensions"
        );
        assert!(mem
            .remember("recon", "port 443 is open on example.com")
            .await
            .is_some());
        assert!(!mem.semantic(), "the failure must be remembered");
        let first = embedder.calls.load(Ordering::Relaxed);
        assert!(first >= 1, "the embedder was never attempted");

        let rows = mem.recall_async("port", 5).await;
        assert_eq!(rows.len(), 1, "keyword fallback must still find the note");
        assert_eq!(
            embedder.calls.load(Ordering::Relaxed),
            first,
            "a broken embedder must not be retried"
        );
        let again = mem.recall_async("443", 5).await;
        assert_eq!(again.len(), 1);
        assert_eq!(embedder.calls.load(Ordering::Relaxed), first);
    }

    #[tokio::test]
    async fn empty_text_is_not_stored() {
        let mem = Memory::new(db(), "s", Arc::new(NoEmbedder));
        assert!(mem.remember("recon", "   ").await.is_none());
        assert!(mem.remember_global("guide", "").await.is_none());
        assert!(mem.recall_async("nothing", 5).await.is_empty());
    }
}
