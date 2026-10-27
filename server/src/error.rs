use axum::{
    extract::multipart::MultipartError,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Bad request: {0}")]
    BadRequest(String),
    #[error("Job not found")]
    NotFound,
    #[error("Job result is not ready")]
    NotReady,
    #[error("Service unavailable")]
    Unavailable,
    #[error("Uploaded file exceeds the maximum allowed size")]
    PayloadTooLarge,
    #[error("Internal server error")]
    Internal,
}

impl From<MultipartError> for AppError {
    fn from(err: MultipartError) -> Self {
        AppError::BadRequest(format!("Multipart error: {}", err))
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
            AppError::NotFound => (StatusCode::NOT_FOUND, "Job not found").into_response(),
            AppError::NotReady => (StatusCode::CONFLICT, "Job result is not ready").into_response(),
            AppError::Unavailable => {
                (StatusCode::SERVICE_UNAVAILABLE, "Job queue unavailable").into_response()
            }
            AppError::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "Uploaded file exceeds the maximum allowed size",
            )
                .into_response(),
            AppError::Internal => {
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response()
            }
        }
    }
}
