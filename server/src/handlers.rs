use crate::crypto::{corrupt, encrypt};
use crate::error::AppError;
use axum::extract::{Multipart, Path, State};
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
};
use tokio::{
    sync::{mpsc, Mutex},
    task,
};
use tracing::{error, info};

const QUEUE_CAPACITY: usize = 100;
const WORKER_COUNT: usize = 2;

type Processor = Box<dyn FnOnce(Bytes, [u8; 32]) -> Result<Bytes, &'static str> + Send + 'static>;
type Jobs = Arc<Mutex<HashMap<u64, JobState>>>;

struct QueuedJob {
    id: u64,
    data: Bytes,
    recipient_key: [u8; 32],
    process: Processor,
}

enum JobState {
    Queued,
    Running,
    Completed(Bytes),
    Failed,
}

#[derive(Clone)]
struct JobQueue {
    sender: mpsc::Sender<QueuedJob>,
    jobs: Jobs,
    next_id: Arc<AtomicU64>,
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
                    let result =
                        task::spawn_blocking(move || (job.process)(job.data, job.recipient_key))
                            .await;

                    let state = match result {
                        Ok(Ok(data)) => JobState::Completed(data),
                        Ok(Err(err)) => {
                            error!(job.id, error = err, "Queued processing job failed");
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
        }
    }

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

pub(crate) fn router() -> Router {
    Router::new()
        .route("/encrypt", post(encrypt_handler))
        .route("/encrypt-corrupt", post(encrypt_and_corrupt_handler))
        .route("/jobs/:job_id", get(job_status_handler))
        .route("/jobs/:job_id/result", get(job_result_handler))
        .with_state(JobQueue::new())
}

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
            data = Some(field.bytes().await?);
        } else if field.name() == Some("public_key") {
            if recipient_key.is_some() {
                return Err(AppError::BadRequest(
                    "Duplicate 'public_key' field".to_string(),
                ));
            }
            let bytes = field.bytes().await?;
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

async fn encrypt_handler(
    queue: State<JobQueue>,
    multipart: Multipart,
) -> Result<Response, AppError> {
    process_file(queue, multipart, encrypt).await
}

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

async fn job_status_handler(
    State(queue): State<JobQueue>,
    Path(job_id): Path<u64>,
) -> Result<Json<JobStatusResponse>, AppError> {
    let jobs = queue.jobs.lock().await;
    let state = jobs.get(&job_id).ok_or(AppError::NotFound)?;

    let response = match state {
        JobState::Queued => JobStatusResponse::Queued,
        JobState::Running => JobStatusResponse::Running,
        JobState::Completed(_) => JobStatusResponse::Completed {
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
    let mut jobs = queue.jobs.lock().await;
    let state = jobs.remove(&job_id).ok_or(AppError::NotFound)?;

    match state {
        JobState::Completed(data) => Ok(data.into_response()),
        pending @ (JobState::Queued | JobState::Running) => {
            jobs.insert(job_id, pending);
            Err(AppError::NotReady)
        }
        JobState::Failed => Err(AppError::Internal),
    }
}
