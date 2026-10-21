use crate::crypto::{corrupt, encrypt};
use crate::error::AppError;
use axum::extract::{Multipart, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{
    response::{IntoResponse, Response},
    Json, Router,
};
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

type Processor = Box<dyn FnOnce(Vec<u8>) -> Vec<u8> + Send + 'static>;
type Jobs = Arc<Mutex<HashMap<u64, JobState>>>;

struct QueuedJob {
    id: u64,
    data: Vec<u8>,
    process: Processor,
}

enum JobState {
    Queued,
    Running,
    Completed(Vec<u8>),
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
                    let result = task::spawn_blocking(move || (job.process)(job.data)).await;

                    let state = match result {
                        Ok(data) => JobState::Completed(data),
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
        data: Vec<u8>,
        process: impl FnOnce(Vec<u8>) -> Vec<u8> + Send + 'static,
    ) -> Result<u64, AppError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.jobs.lock().await.insert(id, JobState::Queued);

        let job = QueuedJob {
            id,
            data,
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
    F: FnOnce(Vec<u8>) -> Vec<u8> + Send + 'static,
{
    while let Some(field) = multipart.next_field().await? {
        if field.name() == Some("file") {
            let data = field.bytes().await?;
            info!("Received file of {} bytes", data.len());

            let job_id = queue.enqueue(Vec::from(data), process).await?;
            let accepted = JobAccepted {
                job_id,
                status_url: format!("/jobs/{job_id}"),
                result_url: format!("/jobs/{job_id}/result"),
            };

            return Ok((StatusCode::ACCEPTED, Json(accepted)).into_response());
        }
    }
    Err(AppError::BadRequest("Missing 'file' field".to_string()))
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
    process_file(queue, multipart, |data| {
        let mut enc = encrypt(data);
        corrupt(&mut enc);
        enc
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
