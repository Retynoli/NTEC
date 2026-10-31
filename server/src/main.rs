//! Entry point for the NTEC HTTP encryption service.
//!
//! Initializes structured logging, configures permissive CORS for the
//! development service, binds to port 3000, and serves the application routes.

mod crypto;
mod error;
mod handlers;

use axum::http::Method;
use tower_http::cors::{Any, CorsLayer};

/// Starts the HTTP service and serves requests until the server exits.
#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();

    tracing::info!("Server running on http://0.0.0.0:3000");

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers(Any);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000")
        .await
        .expect("Failed to create listener");

    let app = handlers::router().layer(cors);

    axum::serve(listener, app).await.unwrap();
}
