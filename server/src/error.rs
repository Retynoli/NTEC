//! Application errors and their HTTP response mappings.

use axum::{
    extract::multipart::MultipartError,
    http::StatusCode,
    response::{IntoResponse, Response},
};

/// Errors returned by request parsing and job processing handlers.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// The request is malformed or contains invalid fields.
    #[error("Bad request: {0}")]
    BadRequest(String),
    /// The requested job does not exist.
    #[error("Job not found")]
    NotFound,
    /// The requested job has not produced a result yet.
    #[error("Job result is not ready")]
    NotReady,
    /// The job queue cannot accept work.
    #[error("Service unavailable")]
    Unavailable,
    /// Job processing failed.
    #[error("Internal server error")]
    Internal,
}

/// Converts multipart parsing failures into client-facing bad-request errors.
impl From<MultipartError> for AppError {
    fn from(err: MultipartError) -> Self {
        AppError::BadRequest(format!("Multipart error: {}", err))
    }
}

/// Maps each application error to its corresponding HTTP status and response.
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
            AppError::NotFound => (StatusCode::NOT_FOUND, "Job not found").into_response(),
            AppError::NotReady => (StatusCode::CONFLICT, "Job result is not ready").into_response(),
            AppError::Unavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, "Job queue unavailable").into_response()
            }
            AppError::Internal => {
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response()
            }
        }
    }
}
