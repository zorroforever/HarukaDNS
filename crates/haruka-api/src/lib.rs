pub mod auth;
pub mod embed;
pub mod error;
pub mod geodata;
pub mod observer;
pub mod routes;
pub mod state;
pub mod ws;

pub use auth::{ApiTokenView, AuthManager, Principal, RequiredAccess, redact_config};
pub use error::{ApiError, ApiResult};
pub use geodata::{GeoDataManager, prepare_geodata_url, resolve_within_data_dir};
pub use observer::{
    DEFAULT_LOG_CAPACITY, EdgeCounter, GeoDataTaskView, HourlyBucket, LiveEvent, LogFilterQuery,
    LogsPage, MetricsObserver, MetricsOverview, PipelinePulseStats, QueryLogSummary, TopItem,
};
pub use routes::build_api_router;
pub use state::{
    ApiInitOptions, ApiState, RuntimeCacheRefresher, RuntimeSubsystems, start_background_handles,
};
