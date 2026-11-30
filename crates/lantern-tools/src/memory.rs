//! Cross-role memory: keyword (FTS5) plus optional local embeddings, fused in
//! Rust. Embeddings are best-effort - if Ollama is down the flow keeps running
//! on keyword search and says so.
//!
//! Two namespaces, both read on every recall: one per engagement scope (what
//! this target taught us) and the shared [`GLOBAL_SCOPE`] where guides live,
//! so a lesson learned on one engagement reaches the next.

use lantern_core::storage::models::MemoryRow;
use lantern_core::storage::Db;
use lantern_llm::embed::Embedder;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Namespace for knowledge that outlives an engagement (guides, playbooks).
pub const GLOBAL_SCOPE: &str = "global";

/// Clip budget for a note: `text_clip` keeps up to this many units of it, and
/// memory is read straight back into the prompt.
const NOTE_BUDGET: usize = 300;
/// Guides carry a little more room: they are replayed on every flow.
const GUIDE_BUDGET: usize = 500;

pub struct Memory {
    db: Arc<Db>,
    scope_key: String,
    embedder: Arc<dyn Embedder>,
    /// Set when an embed attempt failed, so we stop paying for timeouts.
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

    /// True when semantic memory is currently usable.
    pub fn semantic(&self) -> bool {
        !self.embeddings_broken.load(Ordering::Relaxed) && self.embedder.dims() > 0
    }

    /// Store one observation in this engagement's namespace.
    /// Returns `None` when nothing was written.
    pub async fn remember(&self, kind: &str, text: &str) -> Option<i64> {
        self.remember_with(kind, text, 50, "").await
    }

    /// Store a durable statement with an explicit priority (0-100) and scene.
    /// The LLM extractor uses this path; tools use `remember`, which is the
    /// same store with the neutral defaults.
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

    /// Store a note in the shared namespace: every later flow can read it.
    pub async fn remember_global(&self, kind: &str, text: &str) -> Option<i64> {
        self.remember_global_with(kind, text, 70, "").await
    }

    /// Shared-namespace store with an explicit priority and scene.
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

    /// Append a raw L0 observation. Roles and tools call this while a flow
    /// runs; consolidation later distils the useful parts into L1.
    pub fn record_l0(&self, flow_id: Option<&str>, role: &str, text: &str) -> Option<i64> {
        let text = lantern_core::text_clip(text.trim(), 4_000);
        if text.is_empty() {
            return None;
        }
        self.db
            .memory_l0_add(&self.scope_key, flow_id, role, &text)
            .ok()
    }

    /// Keyword recall over this engagement's namespace plus the shared guides.
    pub fn recall(&self, query: &str, limit: i64) -> Vec<MemoryRow> {
        self.db
            .memory_search(&self.scope_key, query, None, limit)
            .unwrap_or_default()
    }

    /// Hybrid recall (FTS + vector fused with RRF) over both namespaces.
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

    /// Render recalled rows as prompt text.
    pub fn render(rows: &[MemoryRow]) -> String {
        rows.iter()
            .map(|r| format!("- [{}] {}", r.kind, r.text))
            .collect::<Vec<_>>()
            .join("\n")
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

        // A different scope must not see it.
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

        // Scoped notes stay put...
        assert!(first.remember("recon", "port 8080 open").await.is_some());
        let other = Memory::new(db.clone(), "other.test", Arc::new(NoEmbedder));
        let rows = other.recall_async("sqlmap", 5).await;
        assert_eq!(rows.len(), 1, "only the guide crosses engagements");
        assert_eq!(rows[0].scope, GLOBAL_SCOPE);
        assert!(other.recall_async("8080", 5).await.is_empty());

        // ...while the first scope still reads from both namespaces.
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

    /// Fix: an embedding failure degrades to keyword recall for the rest of
    /// the process instead of failing recall or retrying the dead backend on
    /// every call.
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
