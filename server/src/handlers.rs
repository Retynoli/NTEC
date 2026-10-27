use crate::{
    crypto::{encrypt_file, is_valid_recipient_key, CHUNK_SIZE, PUBLIC_KEY_LEN},
    error::AppError,
};
use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Multipart, Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::StreamExt;
use serde::Serialize;
use std::{
    collections::HashMap,
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tempfile::{NamedTempFile, TempPath};
use tokio::{
    io::AsyncWriteExt,
    sync::{mpsc, Mutex, OwnedSemaphorePermit, Semaphore},
    task,
};
use tokio_util::io::ReaderStream;
use tracing::{error, info};

const QUEUE_CAPACITY: usize = 2;
const WORKER_COUNT: usize = 2;
const MAX_UPLOAD_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const MAX_MULTIPART_OVERHEAD: usize = 1024 * 1024;

type Jobs = Arc<Mutex<HashMap<u64, JobState>>>;

struct QueuedJob {
    id: u64,
    input_path: TempPath,
    recipient_key: [u8; PUBLIC_KEY_LEN],
    corrupt: bool,
    permit: OwnedSemaphorePermit,
}

enum JobState {
    Queued,
    Running,
    Completed {
        path: TempPath,
        _permit: OwnedSemaphorePermit,
    },
    Failed,
}

#[derive(Clone)]
struct JobQueue {
    sender: mpsc::Sender<QueuedJob>,
    jobs: Jobs,
    next_id: Arc<AtomicU64>,
    slots: Arc<Semaphore>,
}

#[derive(Serialize)]
struct JobAccepted {
    job_id: u64,
    status_url: String,
    result_url: String,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum JobStatusResponse {
    Queued,
    Running,
    Completed { result_url: String },
    Failed,
}

impl JobQueue {
    fn new() -> Self {
        let (sender, receiver) = mpsc::channel::<QueuedJob>(QUEUE_CAPACITY);
        let jobs = Arc::new(Mutex::new(HashMap::new()));
        let receiver = Arc::new(Mutex::new(receiver));

        for _ in 0..WORKER_COUNT {
            let receiver = Arc::clone(&receiver);
            let jobs = Arc::clone(&jobs);

            tokio::spawn(async move {
                loop {
                    let job = receiver.lock().await.recv().await;
                    let Some(job) = job else {
                        break;
                    };

                    jobs.lock().await.insert(job.id, JobState::Running);
                    let result = task::spawn_blocking(move || {
                        let mut output = NamedTempFile::new()?;
                        encrypt_file(
                            job.input_path.as_ref(),
                            output.as_file_mut(),
                            job.recipient_key,
                            job.corrupt,
                        )?;
                        output.as_file_mut().sync_all()?;
                        Ok::<_, io::Error>((output.into_temp_path(), job.permit))
                    })
                    .await;

                    let state = match result {
                        Ok(Ok((path, permit))) => JobState::Completed {
                            path,
                            _permit: permit,
                        },
                        Ok(Err(err)) => {
                            error!(job.id, error = %err, "Queued encryption job failed");
                            JobState::Failed
                        }
                        Err(err) => {
                            error!(job.id, error = %err, "Queued processing task failed");
                            JobState::Failed
                        }
                    };
                    jobs.lock().await.insert(job.id, state);
                }
            });
        }

        Self {
            sender,
            jobs,
            next_id: Arc::new(AtomicU64::new(1)),
            slots: Arc::new(Semaphore::new(QUEUE_CAPACITY)),
        }
    }

    async fn enqueue(
        &self,
        input_path: TempPath,
        recipient_key: [u8; PUBLIC_KEY_LEN],
        corrupt: bool,
        permit: OwnedSemaphorePermit,
    ) -> Result<u64, AppError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.jobs.lock().await.insert(id, JobState::Queued);

        let job = QueuedJob {
            id,
            input_path,
            recipient_key,
            corrupt,
            permit,
        };

        if self.sender.send(job).await.is_err() {
            self.jobs.lock().await.remove(&id);
            return Err(AppError::Unavailable);
        }

        Ok(id)
    }
}

pub(crate) fn router() -> Router {
    Router::new()
        .route("/encrypt", post(encrypt_handler))
        .route("/encrypt-corrupt", post(encrypt_and_corrupt_handler))
        .route("/jobs/:job_id", get(job_status_handler))
        .route("/jobs/:job_id/result", get(job_result_handler))
        .layer(DefaultBodyLimit::max(
            MAX_UPLOAD_BYTES as usize + MAX_MULTIPART_OVERHEAD,
        ))
        .with_state(JobQueue::new())
}

async fn process_file(
    State(queue): State<JobQueue>,
    mut multipart: Multipart,
    corrupt: bool,
) -> Result<Response, AppError> {
    let permit = Arc::clone(&queue.slots)
        .acquire_owned()
        .await
        .map_err(|_| AppError::Unavailable)?;
    let mut data_path = None;
    let mut recipient_key = None;
    let mut received_bytes = 0u64;

    while let Some(field) = multipart.next_field().await? {
        match field.name() {
            Some("file") => {
                if data_path.is_some() {
                    return Err(AppError::BadRequest("Duplicate 'file' field".to_string()));
                }

                let temp_file = NamedTempFile::new().map_err(|err| {
                    error!(error = %err, "Failed to create temporary upload file");
                    AppError::Internal
                })?;
                let mut file = tokio::fs::File::from_std(temp_file.reopen().map_err(|err| {
                    error!(error = %err, "Failed to open temporary upload file");
                    AppError::Internal
                })?);
                let mut field = field;
                while let Some(chunk) = field.chunk().await? {
                    received_bytes = received_bytes.saturating_add(chunk.len() as u64);
                    if received_bytes > MAX_UPLOAD_BYTES {
                        return Err(AppError::PayloadTooLarge);
                    }
                    file.write_all(&chunk).await.map_err(|err| {
                        error!(error = %err, "Failed to write temporary upload file");
                        AppError::Internal
                    })?;
                }
                file.flush().await.map_err(|err| {
                    error!(error = %err, "Failed to flush temporary upload file");
                    AppError::Internal
                })?;
                drop(file);
                data_path = Some(temp_file.into_temp_path());
            }
            Some("public_key") => {
                if recipient_key.is_some() {
                    return Err(AppError::BadRequest(
                        "Duplicate 'public_key' field".to_string(),
                    ));
                }

                let mut bytes = [0u8; PUBLIC_KEY_LEN];
                let mut length = 0;
                let mut field = field;
                while let Some(chunk) = field.chunk().await? {
                    if length + chunk.len() > PUBLIC_KEY_LEN {
                        return Err(AppError::BadRequest(
                            "'public_key' must be 32 bytes".to_string(),
                        ));
                    }
                    bytes[length..length + chunk.len()].copy_from_slice(&chunk);
                    length += chunk.len();
                }
                if length != PUBLIC_KEY_LEN {
                    return Err(AppError::BadRequest(
                        "'public_key' must be 32 bytes".to_string(),
                    ));
                }
                if !is_valid_recipient_key(bytes) {
                    return Err(AppError::BadRequest(
                        "'public_key' is not a valid X25519 public key".to_string(),
                    ));
                }
                recipient_key = Some(bytes);
            }
            _ => {}
        }
    }

    let input_path =
        data_path.ok_or_else(|| AppError::BadRequest("Missing 'file' field".to_string()))?;
    let recipient_key = recipient_key
        .ok_or_else(|| AppError::BadRequest("Missing 'public_key' field".to_string()))?;
    info!(bytes = received_bytes, "Received upload");

    let job_id = queue
        .enqueue(input_path, recipient_key, corrupt, permit)
        .await?;
    let accepted = JobAccepted {
        job_id,
        status_url: format!("/jobs/{job_id}"),
        result_url: format!("/jobs/{job_id}/result"),
    };

    Ok((StatusCode::ACCEPTED, Json(accepted)).into_response())
}

async fn encrypt_handler(
    queue: State<JobQueue>,
    multipart: Multipart,
) -> Result<Response, AppError> {
    process_file(queue, multipart, false).await
}

async fn encrypt_and_corrupt_handler(
    queue: State<JobQueue>,
    multipart: Multipart,
) -> Result<Response, AppError> {
    process_file(queue, multipart, true).await
}

async fn job_status_handler(
    State(queue): State<JobQueue>,
    Path(job_id): Path<u64>,
) -> Result<Json<JobStatusResponse>, AppError> {
    let jobs = queue.jobs.lock().await;
    let state = jobs.get(&job_id).ok_or(AppError::NotFound)?;

    let response = match state {
        JobState::Queued => JobStatusResponse::Queued,
        JobState::Running => JobStatusResponse::Running,
        JobState::Completed { .. } => JobStatusResponse::Completed {
            result_url: format!("/jobs/{job_id}/result"),
        },
        JobState::Failed => JobStatusResponse::Failed,
    };

    Ok(Json(response))
}

async fn job_result_handler(
    State(queue): State<JobQueue>,
    Path(job_id): Path<u64>,
) -> Result<Response, AppError> {
    let state = {
        let mut jobs = queue.jobs.lock().await;
        let state = jobs.remove(&job_id).ok_or(AppError::NotFound)?;
        match state {
            pending @ (JobState::Queued | JobState::Running) => {
                jobs.insert(job_id, pending);
                return Err(AppError::NotReady);
            }
            state => state,
        }
    };

    match state {
        JobState::Completed { path, _permit } => {
            let file = tokio::fs::File::open(&path).await.map_err(|err| {
                error!(job_id, error = %err, "Failed to open encrypted result");
                AppError::Internal
            })?;
            let stream = futures_util::stream::try_unfold(
                (ReaderStream::with_capacity(file, CHUNK_SIZE), path, _permit),
                |(mut reader, path, permit)| async move {
                    match reader.next().await {
                        Some(Ok(chunk)) => Ok(Some((chunk, (reader, path, permit)))),
                        Some(Err(err)) => Err(err),
                        None => Ok(None),
                    }
                },
            );
            let mut response = Response::new(Body::from_stream(stream));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            Ok(response)
        }
        JobState::Failed => Err(AppError::Internal),
        JobState::Queued | JobState::Running => unreachable!("pending jobs are handled above"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::HEADER_LEN;
    use axum::{
        body::{to_bytes, Bytes},
        http::Request,
    };
    use futures_util::stream;
    use tower::ServiceExt;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[tokio::test]
    async fn streams_multipart_uploads_larger_than_the_default_limit() {
        const BOUNDARY: &str = "streaming-test-boundary";
        let input = (0..(3 * 1024 * 1024))
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let private_key = [11; 32];
        let public_key = PublicKey::from(&StaticSecret::from(private_key)).to_bytes();

        let mut chunks: Vec<Result<Bytes, io::Error>> = vec![Ok(Bytes::from_static(
            b"--streaming-test-boundary\r\nContent-Disposition: form-data; name=\"public_key\"\r\n\r\n",
        ))];
        chunks.push(Ok(Bytes::copy_from_slice(&public_key)));
        chunks.push(Ok(Bytes::from_static(
            b"\r\n--streaming-test-boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"large.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n",
        )));
        chunks.extend(
            input
                .chunks(32 * 1024)
                .map(|chunk| Ok(Bytes::copy_from_slice(chunk))),
        );
        chunks.push(Ok(Bytes::from_static(
            b"\r\n--streaming-test-boundary--\r\n",
        )));

        let app = router();
        let request = Request::builder()
            .method("POST")
            .uri("/encrypt")
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={BOUNDARY}"),
            )
            .body(Body::from_stream(stream::iter(chunks)))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let accepted: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        let job_id = accepted["job_id"].as_u64().unwrap();

        let status = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let response = app
                    .clone()
                    .oneshot(
                        Request::get(format!("/jobs/{job_id}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status: serde_json::Value = serde_json::from_slice(
                    &to_bytes(response.into_body(), usize::MAX).await.unwrap(),
                )
                .unwrap();
                match status["status"].as_str() {
                    Some("completed") => break status,
                    Some("failed") => panic!("Streaming encryption job failed"),
                    Some("queued" | "running") => tokio::task::yield_now().await,
                    _ => panic!("Unexpected job status"),
                }
            }
        })
        .await
        .expect("Streaming encryption job did not complete in time");

        let result_url = status["result_url"].as_str().unwrap();
        let response = app
            .oneshot(Request::get(result_url).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let encrypted = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let chunks = input.len().div_ceil(CHUNK_SIZE);
        assert_eq!(
            encrypted.len(),
            HEADER_LEN + input.len() + 20 * (chunks + 1)
        );
    }
}
