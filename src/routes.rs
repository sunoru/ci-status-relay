use std::sync::Arc;

use axum::{
    Json,
    extract::{DefaultBodyLimit, State},
    routing::{get, post},
};
use axum_auth::AuthBearer;
use tracing::debug;

use crate::{
    error::{AppError, AppResult},
    relay::RelayPayload,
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
    State(state): State<Arc<AppState>>,
    AuthBearer(jwt_token): AuthBearer,
    Json(payload): Json<RelayPayload>,
) -> AppResult<&'static str> {
    let claims = state
        .github_oidc_verifier()
        .verify(&jwt_token)
        .map_err(|e| {
            debug!("JWT verification failed: {e}");
            AppError::Unauthorized("invalid token".to_owned())
        })?;
    crate::relay::relay(payload, claims, state.identities()).await?;
    Ok("OK")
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
