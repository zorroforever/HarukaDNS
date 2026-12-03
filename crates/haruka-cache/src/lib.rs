pub mod error;
pub mod key;
pub mod manager;
pub mod persistence;
pub mod singleflight;
pub mod store;

pub use error::{CacheError, CacheResult};
pub use key::{DEFAULT_CLIENT_V4_SCOPE_PREFIX, DEFAULT_CLIENT_V6_SCOPE_PREFIX, ScopedCacheKey};
pub use manager::CacheManager;
pub use persistence::{CACHE_DUMP_MAGIC, CACHE_DUMP_VERSION, LoadDumpOutcome};
pub use singleflight::{SingleflightGroup, SingleflightOutcome};
pub use store::{
    CacheEntryStatus, CacheInspectEntry, CacheInspectPage, CacheInspectQuery,
    CacheRefreshCallback, CacheStats, CacheStatusFilter, PrefetchPolicy, PrefetchSchedulerHandle,
    RcodeTtlCaps, ScopedCache,
};
