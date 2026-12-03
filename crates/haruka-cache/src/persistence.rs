use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::error::{CacheError, CacheResult};
use crate::key::ScopedCacheKey;
use crate::store::{CacheEntryRecord, ScopedCache, now_unix_ms};

/// Binary file header magic for HarukaDNS cache dumps.
pub const CACHE_DUMP_MAGIC: &[u8; 4] = b"HKC1";
/// Current binary format version.
pub const CACHE_DUMP_VERSION: u32 = 1;

static DUMP_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedEntry {
    key: ScopedCacheKey,
    wire_message: Vec<u8>,
    inserted_at_unix_ms: u64,
    original_ttl: u32,
    lazy_ttl_secs: u64,
    rcode: u16,
    upstream_id: Option<String>,
    hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCacheDump {
    cache_id: String,
    saved_at_unix_ms: u64,
    entries: Vec<PersistedEntry>,
}

/// Outcome of loading a cache persistence dump on startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadDumpOutcome {
    /// Dump file did not exist yet (fresh start).
    NotFound,
    /// Dump decoded cleanly.
    Loaded {
        restored: usize,
        skipped_expired: usize,
    },
    /// Dump was corrupted or had an incompatible magic/version; cache started empty gracefully.
    CorruptedFallback { reason: String },
}

impl ScopedCache {
    /// Atomically snapshot all non-expired entries to `path` using `HKC1` header +
    /// pure-Rust gzip (`flate2`/`miniz_oxide`) + `postcard` encoding (temp file + rename).
    pub async fn save_to_file(&self, path: &Path) -> CacheResult<usize> {
        self.inner.run_pending_tasks().await;

        let mut entries = Vec::new();
        for (key, entry) in self.inner.iter() {
            if entry.elapsed_secs() >= entry.retention_secs() {
                continue;
            }
            entries.push(PersistedEntry {
                key: (*key).clone(),
                wire_message: entry.wire_message.clone(),
                inserted_at_unix_ms: entry.inserted_at_unix_ms,
                original_ttl: entry.original_ttl,
                lazy_ttl_secs: entry.lazy_ttl_secs,
                rcode: entry.rcode,
                upstream_id: entry.upstream_id.clone(),
                hits: entry.hits.load(Ordering::Relaxed),
            });
        }

        let count = entries.len();
        let dump = PersistedCacheDump {
            cache_id: self.id.clone(),
            saved_at_unix_ms: now_unix_ms(),
            entries,
        };

        let raw_payload =
            postcard::to_allocvec(&dump).map_err(|err| CacheError::Codec(err.to_string()))?;

        let mut compressed = Vec::with_capacity(8 + raw_payload.len() / 2);
        compressed.extend_from_slice(CACHE_DUMP_MAGIC);
        compressed.extend_from_slice(&CACHE_DUMP_VERSION.to_le_bytes());
        {
            let mut encoder = GzEncoder::new(&mut compressed, Compression::fast());
            encoder
                .write_all(&raw_payload)
                .map_err(|err| CacheError::Codec(err.to_string()))?;
            encoder
                .finish()
                .map_err(|err| CacheError::Codec(err.to_string()))?;
        }

        let target = path.to_path_buf();
        tokio::task::spawn_blocking(move || write_bytes_atomic(&target, &compressed))
            .await
            .map_err(|err| CacheError::Codec(err.to_string()))??;

        Ok(count)
    }

    /// Restore non-expired entries from a persistence dump file.
    /// Corrupted files or incompatible headers degrade gracefully without failing startup.
    pub async fn load_from_file(&self, path: &Path) -> CacheResult<LoadDumpOutcome> {
        if !path.exists() {
            return Ok(LoadDumpOutcome::NotFound);
        }

        let target = path.to_path_buf();
        let bytes = tokio::task::spawn_blocking(move || std::fs::read(&target))
            .await
            .map_err(|err| CacheError::Codec(err.to_string()))?
            .map_err(|source| CacheError::Io {
                path: path.display().to_string(),
                source,
            })?;

        if bytes.len() < 8 {
            tracing::warn!(path = %path.display(), "cache dump truncated; starting empty");
            return Ok(LoadDumpOutcome::CorruptedFallback {
                reason: "file shorter than 8-byte header".to_string(),
            });
        }

        if &bytes[..4] != CACHE_DUMP_MAGIC {
            tracing::warn!(path = %path.display(), "cache dump magic mismatch; starting empty");
            return Ok(LoadDumpOutcome::CorruptedFallback {
                reason: "invalid magic header".to_string(),
            });
        }

        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if version != CACHE_DUMP_VERSION {
            tracing::warn!(
                path = %path.display(),
                found_version = version,
                expected_version = CACHE_DUMP_VERSION,
                "cache dump version mismatch; starting empty"
            );
            return Ok(LoadDumpOutcome::CorruptedFallback {
                reason: format!("unsupported version {version}"),
            });
        }

        let mut decoder = GzDecoder::new(&bytes[8..]);
        let mut raw_payload = Vec::new();
        if let Err(err) = decoder.read_to_end(&mut raw_payload) {
            tracing::warn!(path = %path.display(), error = %err, "cache dump decompression failed; starting empty");
            return Ok(LoadDumpOutcome::CorruptedFallback {
                reason: format!("decompression failed: {err}"),
            });
        }

        let dump: PersistedCacheDump = match postcard::from_bytes(&raw_payload) {
            Ok(d) => d,
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "cache dump postcard decode failed; starting empty");
                return Ok(LoadDumpOutcome::CorruptedFallback {
                    reason: format!("decode failed: {err}"),
                });
            }
        };

        let now_ms = now_unix_ms();
        let now_inst = Instant::now();
        let mut restored = 0usize;
        let mut skipped_expired = 0usize;

        for item in dump.entries {
            let elapsed_ms = now_ms.saturating_sub(item.inserted_at_unix_ms);
            let elapsed_secs = elapsed_ms / 1000;
            let retention_secs = u64::from(item.original_ttl).max(item.lazy_ttl_secs);
            if elapsed_secs >= retention_secs {
                skipped_expired += 1;
                continue;
            }

            // Reconstruct monotonic instant reflecting elapsed age (clamped if process uptime is shorter).
            let inserted_at = now_inst
                .checked_sub(Duration::from_millis(elapsed_ms))
                .unwrap_or(now_inst);

            let effective_original_ttl = if now_inst
                .checked_sub(Duration::from_millis(elapsed_ms))
                .is_some()
            {
                item.original_ttl
            } else {
                // Process started after entry insertion; fold already-elapsed seconds into TTL fields.
                u64::from(item.original_ttl).saturating_sub(elapsed_secs) as u32
            };
            let effective_lazy_ttl = if now_inst
                .checked_sub(Duration::from_millis(elapsed_ms))
                .is_some()
            {
                item.lazy_ttl_secs
            } else {
                item.lazy_ttl_secs.saturating_sub(elapsed_secs)
            };

            let record = CacheEntryRecord {
                wire_message: item.wire_message,
                inserted_at_unix_ms: item.inserted_at_unix_ms,
                inserted_at,
                original_ttl: effective_original_ttl,
                lazy_ttl_secs: effective_lazy_ttl,
                rcode: item.rcode,
                upstream_id: item.upstream_id,
                hits: Arc::new(AtomicU64::new(item.hits)),
                prefetched: Arc::new(AtomicBool::new(false)),
            };

            self.inner.insert(item.key, record).await;
            restored += 1;
        }

        self.inner.run_pending_tasks().await;
        Ok(LoadDumpOutcome::Loaded {
            restored,
            skipped_expired,
        })
    }
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> CacheResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| CacheError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let seq = DUMP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cache.dump");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let mut f = std::fs::File::create(&tmp_path).map_err(|source| CacheError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
        f.write_all(bytes).map_err(|source| CacheError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
        f.sync_all().map_err(|source| CacheError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
    }

    std::fs::rename(&tmp_path, path).map_err(|source| {
        let _ = std::fs::remove_file(&tmp_path);
        CacheError::Io {
            path: path.display().to_string(),
            source,
        }
    })?;

    Ok(())
}
