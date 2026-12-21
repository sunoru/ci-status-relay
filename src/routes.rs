use std::sync::Arc;

use axum::{
    Json,
    extract::{DefaultBodyLimit, State},
    routing::{get, post},
};

use crate::{
    error::AppResult,
    sealed::{SealedPayload, SealedTarget},
    state::AppState,
};

pub(crate) fn build_router(state: Arc<AppState>) -> axum::Router {
    axum::Router::new()
        .route("/", get(home).post(relay))
        .route("/seal", post(seal))
        .route("/recipient", get(get_recipient))
        .layer(DefaultBodyLimit::max(16 * 1024)) // 16 KiB
        .with_state(state)
}

async fn home() -> &'static str {
    "CI Status Relay"
}

async fn relay(
    State(_state): State<Arc<AppState>>,
    Json(_target): Json<String>,
) -> AppResult<&'static str> {
    todo!();
    // Ok("OK")
}

async fn seal(
    State(state): State<Arc<AppState>>,
    Json(target): Json<SealedTarget>,
) -> AppResult<String> {
    let payload = SealedPayload::new(target);
    Ok(payload.seal(state.recipient())?)
}

async fn get_recipient(State(state): State<Arc<AppState>>) -> String {
    state.recipient().to_string()
}
