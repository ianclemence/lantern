
pub mod graph;
pub mod models;
pub mod queries;
pub mod schema;

use crate::error::{CoreError, Result};
use rusqlite::Connection;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

pub struct Db {
    conn: Mutex<Connection>,
    memory_cache: Mutex<MemoryCache>,
}

pub(crate) struct CachedEmbedding {
    pub(crate) id: i64,
    pub(crate) norm: f32,
    pub(crate) values: Vec<f32>,
}

pub(crate) struct EmbeddingIndex {
    pub(crate) rows: Vec<CachedEmbedding>,
    pub(crate) scopes: HashMap<String, Vec<usize>>,
}

pub(crate) struct Posting {
    pub(crate) row: usize,
    pub(crate) tf: u32,
}

pub(crate) struct IndexedRow {
    pub(crate) id: i64,
    pub(crate) scope: String,
    pub(crate) priority: i64,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    pub(crate) len: f64,
}

pub(crate) struct TextIndex {
    pub(crate) rows: Vec<IndexedRow>,
    pub(crate) postings: HashMap<String, Vec<Posting>>,
    pub(crate) avg_len: f64,
}

#[derive(Default)]
pub(crate) struct MemoryCache {
    pub(crate) embeddings: Option<Arc<EmbeddingIndex>>,
    pub(crate) text: Option<Arc<TextIndex>>,
    pub(crate) keyword: HashMap<(String, String, i64), Vec<models::MemoryRow>>,
    pub(crate) vector: HashMap<(String, Vec<u32>, i64), Vec<models::MemoryRow>>,
}

#[derive(Debug)]
struct InvalidStoredState(String);

impl std::fmt::Display for InvalidStoredState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stored state {:?} is not a known value", self.0)
    }
}

impl std::error::Error for InvalidStoredState {}

pub(crate) fn parse_state_cell<T>(
    raw: String,
    parse: fn(&str) -> Option<T>,
) -> rusqlite::Result<T> {
    parse(&raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(InvalidStoredState(raw)),
        )
    })
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| CoreError::io(parent.display().to_string(), e))?;
        }
        let conn = Connection::open(path)?;

        conn.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        conn.query_row("PRAGMA busy_timeout=5000", [], |_| Ok(()))?;
        conn.execute_batch(
            "PRAGMA synchronous=NORMAL;
             PRAGMA auto_vacuum=INCREMENTAL;
             PRAGMA foreign_keys=ON;
             PRAGMA temp_store=MEMORY;",
        )?;

        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version < schema::SCHEMA_VERSION {

            if version >= 1 && version < 2 {

                if let Err(e) =
                    conn.execute_batch("ALTER TABLE commands ADD COLUMN resolved_ips TEXT;")
                {
                    if !e.to_string().contains("duplicate column name") {
                        return Err(e.into());
                    }
                }
            }
            if version >= 1 && version < 5 {
                
                if let Err(e) = conn.execute_batch("ALTER TABLE flows ADD COLUMN session_id TEXT;")
                {
                    if !e.to_string().contains("duplicate column name") {
                        return Err(e.into());
                    }
                }
            }
            if version >= 1 && version < 4 {

                for column in [
                    "ALTER TABLE memory ADD COLUMN priority INTEGER NOT NULL DEFAULT 50;",
                    "ALTER TABLE memory ADD COLUMN scene TEXT NOT NULL DEFAULT '';",
                    "ALTER TABLE memory ADD COLUMN source_ids TEXT NOT NULL DEFAULT '';",
                    "ALTER TABLE memory ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}';",
                    "ALTER TABLE memory ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;",
                    "ALTER TABLE memory ADD COLUMN version INTEGER NOT NULL DEFAULT 0;",
                ] {
                    if let Err(e) = conn.execute_batch(column) {
                        if !e.to_string().contains("duplicate column name") {
                            return Err(e.into());
                        }
                    }
                }
                conn.execute_batch(
                    "UPDATE memory SET updated_at = created_at WHERE updated_at = 0;",
                )?;
            }
            if version >= 1 && version < 10 {
                if let Err(e) = conn.execute_batch("ALTER TABLE queue ADD COLUMN options TEXT;") {
                    if !e.to_string().contains("duplicate column name") {
                        return Err(e.into());
                    }
                }
            }
            conn.execute_batch(schema::DDL)?;
            conn.execute_batch(&format!("PRAGMA user_version={}", schema::SCHEMA_VERSION))?;
            tracing::info!(
                from = version,
                to = schema::SCHEMA_VERSION,
                "database schema migrated"
            );
        }

        Ok(Self {
            conn: Mutex::new(conn),
            memory_cache: Mutex::new(MemoryCache::default()),
        })
    }

    pub(crate) fn memory_cache_lock(&self) -> MutexGuard<'_, MemoryCache> {
        self.memory_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn invalidate_memory_cache(&self, embeddings: bool, text: bool) {
        let mut cache = self.memory_cache_lock();
        cache.keyword.clear();
        cache.vector.clear();
        if embeddings {
            cache.embeddings = None;
        }
        if text {
            cache.text = None;
        }
    }

    pub fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| CoreError::Other("database lock poisoned".into()))?;
        f(&guard)
    }

    pub fn with_ok<T>(&self, f: impl FnOnce(&Connection) -> T) -> Result<T> {
        self.with(|c| Ok(f(c)))
    }

    pub fn file_size(&self) -> u64 {
        self.with_ok(|_| 0).unwrap_or(0);
        std::fs::metadata(self.path()).map(|m| m.len()).unwrap_or(0)
    }

    pub fn path(&self) -> std::path::PathBuf {
        self.with_ok(|c| c.path().map(std::path::PathBuf::from).unwrap_or_default())
            .unwrap_or_default()
    }

    pub fn incremental_vacuum(&self) -> Result<()> {
        self.with(|c| {
            
            c.execute("PRAGMA incremental_vacuum", [])?;
            Ok(())
        })
    }

    pub fn full_vacuum(&self) -> Result<()> {
        self.with(|c| {
            c.execute_batch("VACUUM;")?;
            Ok(())
        })
    }

    pub fn integrity_ok(&self) -> Result<bool> {
        self.with(|c| {
            let v: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
            Ok(v == "ok")
        })
    }
}

pub fn encode_embedding(values: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 4);
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

pub fn decode_embedding(blob: &[u8]) -> Option<Vec<f32>> {
    if blob.len() % 4 != 0 || blob.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(blob.len() / 4);
    for chunk in blob.chunks_exact(4) {
        out.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Some(out)
}

pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for i in 0..a.len() {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    if na == 0.0 || nb == 0.0 {
        return 0.0;
    }
    dot / (na.sqrt() * nb.sqrt())
}

pub fn dot_fast(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len();
    if n != b.len() {
        return 0.0;
    }
    let mut s0 = 0.0f32;
    let mut s1 = 0.0f32;
    let mut s2 = 0.0f32;
    let mut s3 = 0.0f32;
    let mut s4 = 0.0f32;
    let mut s5 = 0.0f32;
    let mut s6 = 0.0f32;
    let mut s7 = 0.0f32;
    let mut i = 0usize;
    while i + 8 <= n {
        s0 += a[i] * b[i];
        s1 += a[i + 1] * b[i + 1];
        s2 += a[i + 2] * b[i + 2];
        s3 += a[i + 3] * b[i + 3];
        s4 += a[i + 4] * b[i + 4];
        s5 += a[i + 5] * b[i + 5];
        s6 += a[i + 6] * b[i + 6];
        s7 += a[i + 7] * b[i + 7];
        i += 8;
    }
    let mut sum = ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7));
    while i < n {
        sum += a[i] * b[i];
        i += 1;
    }
    sum
}

pub fn norm_fast(a: &[f32]) -> f32 {
    dot_fast(a, a).max(0.0).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedding_roundtrip() {
        let v = vec![0.1f32, -2.5, 3.75, 0.0];
        let blob = encode_embedding(&v);
        assert_eq!(blob.len(), 16);
        let back = decode_embedding(&blob).unwrap();
        for (x, y) in v.iter().zip(back.iter()) {
            assert!((x - y).abs() < 1e-6);
        }
        assert!(decode_embedding(&[0, 1, 2]).is_none());
    }

    #[test]
    fn cosine_behaves() {
        assert!((cosine(&[1.0, 0.0], &[2.0, 0.0]) - 1.0).abs() < 1e-6);
        assert!(cosine(&[1.0, 0.0], &[0.0, 1.0]).abs() < 1e-6);
        assert_eq!(cosine(&[0.0, 0.0], &[1.0, 0.0]), 0.0);
        assert_eq!(cosine(&[1.0], &[1.0, 2.0]), 0.0);
        let a = [0.1f32, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9];
        let b = [0.9f32, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1];
        assert!((dot_fast(&a, &b) - a.iter().zip(b).map(|(x, y)| x * y).sum::<f32>()).abs() < 1e-5);
    }
}
