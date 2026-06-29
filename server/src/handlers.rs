use crate::crypto::{corrupt, encrypt};
use crate::error::AppError;
use axum::routing::post;
use axum::{
    extract::Multipart,
    response::{IntoResponse, Response},
    Router,
};
use tokio::task;
use tracing::info;

pub(crate) fn router() -> Router {
    Router::new()
        .route("/encrypt", post(encrypt_handler))
        .route("/encrypt-corrupt", post(encrypt_and_corrupt_handler))
}

async fn encrypt_handler(mut multipart: Multipart) -> Result<Response, AppError> {
    while let Some(field) = multipart.next_field().await? {
        if field.name() == Some("file") {
            let data = field.bytes().await?;
            info!("Received file of {} bytes", data.len());

            let encrypted = task::spawn_blocking(move || encrypt(&data))
                .await
                .map_err(|_| AppError::Internal)?;

            return Ok(encrypted.into_response());
        }
    }
    Err(AppError::BadRequest("Missing 'file' field".to_string()))
}

async fn encrypt_and_corrupt_handler(mut multipart: Multipart) -> Result<Response, AppError> {
    while let Some(field) = multipart.next_field().await? {
        if field.name() == Some("file") {
            let data = field.bytes().await?;

            info!(
                "Received file for corruption test, size: {} bytes",
                data.len()
            );

            let encrypted = task::spawn_blocking(move || {
                let mut enc = encrypt(&data);
                corrupt(&mut enc);
                enc
            })
            .await
            .map_err(|_| AppError::Internal)?;

            return Ok(encrypted.into_response());
        }
    }
    Err(AppError::BadRequest("Missing 'file' field".to_string()))
}
