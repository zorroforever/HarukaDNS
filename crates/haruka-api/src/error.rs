use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use haruka_pipeline::ValidationReport;
use serde::Serialize;

pub type ApiResult<T> = Result<T, ApiError>;

/// Structured API error mapped cleanly to HTTP status codes and JSON payloads.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("validation failed")]
    Validation(Box<ValidationReport>),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("bad gateway: {0}")]
    BadGateway(String),
    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<ValidationReport>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message, report) = match self {
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "unauthorized", msg, None),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", msg, None),
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, "bad_request", msg, None),
            Self::Validation(rep) => (
                StatusCode::BAD_REQUEST,
                "validation_failed",
                "configuration or pipeline validation failed".to_string(),
                Some(*rep),
            ),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", msg, None),
            Self::Conflict(msg) => (StatusCode::CONFLICT, "conflict", msg, None),
            Self::BadGateway(msg) => (StatusCode::BAD_GATEWAY, "bad_gateway", msg, None),
            Self::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error", msg, None),
        };

        let body = ErrorBody {
            error: ErrorDetail {
                code,
                message,
                report,
            },
        };
        (status, Json(body)).into_response()
    }
}
