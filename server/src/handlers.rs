//! HTTP endpoints and asynchronous job processing for file encryption.
//!
//! Upload routes validate multipart file and public-key fields, enqueue work,
//! and return a job identifier. Separate routes expose job status and retrieve
//! completed results.

use crate::crypto::{corrupt, encrypt};
use crate::error::AppError;
use axum::extract::multipart::Field;
use axum::extract::{DefaultBodyLimit, Multipart, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{
    body::Bytes,
    response::{IntoResponse, Response},
    Json, Router,
};
use bytes::BytesMut;
use serde::Serialize;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, Mutex},
    task,
};
use tracing::{error, info};

const QUEUE_CAPACITY: usize = 100;
const WORKER_COUNT: usize = 2;
const MAX_UPLOAD_SIZE: usize = 256 * 1024 * 1024;
const MULTIPART_OVERHEAD_LIMIT: usize = 64 * 1024;
const MAX_REQUEST_SIZE: usize = MAX_UPLOAD_SIZE + MULTIPART_OVERHEAD_LIMIT;
const COMPLETED_JOB_RETENTION: Duration = Duration::from_secs(30 * 60);
const FAILED_JOB_RETENTION: Duration = Duration::from_secs(10 * 60);
const JOB_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

fn exceeds_limit(current_size: usize, incoming_size: usize, limit: usize) -> bool {
    current_size
        .checked_add(incoming_size)
        .map_or(true, |size| size > limit)
}

/// An owned operation that processes uploaded bytes for a recipient.
type Processor = Box<dyn FnOnce(Bytes, [u8; 32]) -> Result<Bytes, &'static str> + Send + 'static>;

/// Shared state map holding the latest status or result for each job.
type Jobs = Arc<Mutex<HashMap<u64, JobState>>>;

/// Work item sent to an encryption worker.
struct QueuedJob {
    /// Unique identifier used by status and result endpoints.
    id: u64,
    /// File contents submitted for processing.
    data: Bytes,
    /// X25519 public key to which the output is encrypted.
    recipient_key: [u8; 32],
    /// Processing operation to execute for this job.
    process: Processor,
}

/// Current state of a queued encryption job.
enum JobState {
    /// Accepted and waiting for a worker.
    Queued,
    /// Currently being processed by a worker.
    Running,
    /// Successfully processed; contains the result bytes.
    Completed { data: Bytes, finished_at: Instant },
    /// Processing failed.
    Failed { failed_at: Instant },
}

impl JobState {
    fn is_expired(&self, now: Instant) -> bool {
        let (finished_at, retention) = match self {
            Self::Completed { finished_at, .. } => (*finished_at, COMPLETED_JOB_RETENTION),
            Self::Failed { failed_at } => (*failed_at, FAILED_JOB_RETENTION),
            Self::Queued | Self::Running => return false,
        };

        now.duration_since(finished_at) >= retention
    }
}

/// Sender, job state, and identifier allocator shared by request handlers.
#[derive(Clone)]
struct JobQueue {
    /// Bounded channel used to dispatch work to workers.
    sender: mpsc::Sender<QueuedJob>,
    /// Job states and completed results.
    jobs: Jobs,
    /// Monotonically allocated job identifiers.
    next_id: Arc<AtomicU64>,
}

/// Response body returned when the server accepts an encryption job.
#[derive(Serialize)]
struct JobAccepted {
    /// Identifier used to query the job and fetch its result.
    job_id: u64,
    /// Relative URL for polling the job status.
    status_url: String,
    /// Relative URL for retrieving the encrypted result.
    result_url: String,
}

/// JSON representation of an encryption job's state.
#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum JobStatusResponse {
    /// The job is waiting for a worker.
    Queued,
    /// A worker is processing the job.
    Running,
    /// Processing completed; includes the URL for the result.
    Completed { result_url: String },
    /// Processing failed.
    Failed,
}

impl JobQueue {
    /// Creates a bounded queue and starts the configured worker tasks.
    fn new() -> Self {
        let (sender, receiver) = mpsc::channel::<QueuedJob>(QUEUE_CAPACITY);
        let jobs = Arc::new(Mutex::new(HashMap::new()));
        let receiver = Arc::new(Mutex::new(receiver));

        for _ in 0..WORKER_COUNT {
            let receiver = Arc::clone(&receiver);
            let jobs = Arc::clone(&jobs);

            tokio::spawn(async move {
                while let Some(job) = receiver.lock().await.recv().await {
                    jobs.lock().await.insert(job.id, JobState::Running);

                    let result =
                        task::spawn_blocking(move || (job.process)(job.data, job.recipient_key))
                            .await;

                    let state = match result {
                        Ok(Ok(data)) => JobState::Completed {
                            data,
                            finished_at: Instant::now(),
                        },
                        Ok(Err(err)) => {
                            error!(job.id, error = err, "Queued processing job failed");
                            JobState::Failed {
                                failed_at: Instant::now(),
                            }
                        }
                        Err(err) => {
                            error!(job.id, error = %err, "Queued processing task failed");
                            JobState::Failed {
                                failed_at: Instant::now(),
                            }
                        }
                    };
                    jobs.lock().await.insert(job.id, state);
                }
            });
        }

        let cleanup_jobs = Arc::clone(&jobs);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(JOB_CLEANUP_INTERVAL);
            loop {
                interval.tick().await;

                cleanup_jobs
                    .lock()
                    .await
                    .retain(|_, state| !state.is_expired(Instant::now()));
            }
        });

        Self {
            sender,
            jobs,
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Registers and dispatches a job, returning its identifier once queued.
    async fn enqueue(
        &self,
        data: Bytes,
        recipient_key: [u8; 32],
        process: impl FnOnce(Bytes, [u8; 32]) -> Result<Bytes, &'static str> + Send + 'static,
    ) -> Result<u64, AppError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.jobs.lock().await.insert(id, JobState::Queued);

        let job = QueuedJob {
            id,
            data,
            recipient_key,
            process: Box::new(process),
        };

        if self.sender.send(job).await.is_err() {
            self.jobs.lock().await.remove(&id);
            return Err(AppError::Unavailable);
        }

        Ok(id)
    }
}

/// Builds the application's routes and initializes its shared job queue.
pub(crate) fn router() -> Router {
    Router::new()
        .route("/encrypt", post(encrypt_handler))
        .route("/encrypt-corrupt", post(encrypt_and_corrupt_handler))
        .route("/jobs/:job_id", get(job_status_handler))
        .route("/jobs/:job_id/result", get(job_result_handler))
        .with_state(JobQueue::new())
        .layer(DefaultBodyLimit::max(MAX_REQUEST_SIZE))
}

/// Reads a multipart field without buffering more than its allowed size.
async fn read_bounded_field(
    mut field: Field<'_>,
    max_size: usize,
    too_large: AppError,
) -> Result<Bytes, AppError> {
    let mut data = BytesMut::new();

    while let Some(chunk) = field.chunk().await? {
        if exceeds_limit(data.len(), chunk.len(), max_size) {
            return Err(too_large);
        }
        data.extend_from_slice(&chunk);
    }

    Ok(data.freeze())
}

/// Reads the required multipart fields and enqueues their processing operation.
///
/// The request must contain exactly one `file` field and one 32-byte
/// `public_key` field. On success, returns an HTTP 202 response containing the
/// job identifier and its status/result URLs.
async fn process_file<F>(
    State(queue): State<JobQueue>,
    mut multipart: Multipart,
    process: F,
) -> Result<Response, AppError>
where
    F: FnOnce(Bytes, [u8; 32]) -> Result<Bytes, &'static str> + Send + 'static,
{
    let mut data = None;
    let mut recipient_key = None;

    while let Some(field) = multipart.next_field().await? {
        if field.name() == Some("file") {
            if data.is_some() {
                return Err(AppError::BadRequest("Duplicate 'file' field".to_string()));
            }
            data =
                Some(read_bounded_field(field, MAX_UPLOAD_SIZE, AppError::PayloadTooLarge).await?);
        } else if field.name() == Some("public_key") {
            if recipient_key.is_some() {
                return Err(AppError::BadRequest(
                    "Duplicate 'public_key' field".to_string(),
                ));
            }
            let bytes = read_bounded_field(
                field,
                32,
                AppError::BadRequest("'public_key' must be 32 bytes".to_string()),
            )
            .await?;
            recipient_key =
                Some(bytes.as_ref().try_into().map_err(|_| {
                    AppError::BadRequest("'public_key' must be 32 bytes".to_string())
                })?);
        }
    }

    let data = data.ok_or_else(|| AppError::BadRequest("Missing 'file' field".to_string()))?;
    let recipient_key = recipient_key
        .ok_or_else(|| AppError::BadRequest("Missing 'public_key' field".to_string()))?;

    info!("Received file of {} bytes", data.len());

    let job_id = queue.enqueue(data, recipient_key, process).await?;
    let accepted = JobAccepted {
        job_id,
        status_url: format!("/jobs/{job_id}"),
        result_url: format!("/jobs/{job_id}/result"),
    };

    Ok((StatusCode::ACCEPTED, Json(accepted)).into_response())
}

/// Accepts a file upload and queues encryption for the supplied public key.
async fn encrypt_handler(
    queue: State<JobQueue>,
    multipart: Multipart,
) -> Result<Response, AppError> {
    process_file(queue, multipart, encrypt).await
}

/// Accepts a file upload and queues encryption followed by deliberate
/// corruption of the resulting bytes.
async fn encrypt_and_corrupt_handler(
    queue: State<JobQueue>,
    multipart: Multipart,
) -> Result<Response, AppError> {
    process_file(queue, multipart, |data, recipient_key| {
        let enc = encrypt(data, recipient_key)?;
        let mut enc = enc
            .try_into_mut()
            .unwrap_or_else(|data| BytesMut::from(data.as_ref()));
        corrupt(&mut enc);
        Ok(enc.freeze())
    })
    .await
}

/// Returns the current state of the identified job.
///
/// Completed jobs include a relative URL from which the result can be fetched.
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
        JobState::Failed { .. } => JobStatusResponse::Failed,
    };

    Ok(Json(response))
}

/// Returns and removes a completed result, or reports that it is not ready.
///
/// Pending jobs remain available for subsequent status checks and retrieval
/// attempts. Failed jobs produce an internal-server-error response.
async fn job_result_handler(
    State(queue): State<JobQueue>,
    Path(job_id): Path<u64>,
) -> Result<Response, AppError> {
    let mut jobs = queue.jobs.lock().await;
    let state = jobs.remove(&job_id).ok_or(AppError::NotFound)?;

    match state {
        JobState::Completed { data, .. } => Ok(data.into_response()),
        pending @ (JobState::Queued | JobState::Running) => {
            jobs.insert(job_id, pending);
            Err(AppError::NotReady)
        }
        JobState::Failed { .. } => Err(AppError::Internal),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_size_limit_accepts_exact_limit_and_rejects_larger_fields() {
        assert!(!exceeds_limit(MAX_UPLOAD_SIZE, 0, MAX_UPLOAD_SIZE));
        assert!(exceeds_limit(MAX_UPLOAD_SIZE, 1, MAX_UPLOAD_SIZE));
        assert!(exceeds_limit(usize::MAX, 1, MAX_UPLOAD_SIZE));
        assert_eq!(MAX_UPLOAD_SIZE, 256 * 1024 * 1024);
        assert_eq!(MAX_REQUEST_SIZE, MAX_UPLOAD_SIZE + MULTIPART_OVERHEAD_LIMIT);
    }

    #[test]
    fn job_expiry_removes_only_completed_and_failed_jobs_after_retention() {
        let now = Instant::now();
        let mut jobs = HashMap::from([
            (
                1,
                JobState::Completed {
                    data: Bytes::new(),
                    finished_at: now - COMPLETED_JOB_RETENTION,
                },
            ),
            (
                2,
                JobState::Failed {
                    failed_at: now - FAILED_JOB_RETENTION,
                },
            ),
            (3, JobState::Queued),
            (4, JobState::Running),
        ]);

        jobs.retain(|_, state| !state.is_expired(now));

        assert_eq!(jobs.len(), 2);
        assert!(jobs.contains_key(&3));
        assert!(jobs.contains_key(&4));
    }
}
