use age::pq::Identity;
use serde::{Deserialize, Serialize};

use crate::{
    error::{AppError, AppResult},
    github,
    sealed::SealedPayload,
    utils::reqwest_client,
};

// https://codeberg.org/api/swagger#/repository/repoCreateStatus
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ForgejoCommitStatus {
    Pending,
    Success,
    Error,
    Failure,
    Warning,
    Skipped,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RelayPayload {
    sealed: String,
    state: ForgejoCommitStatus,
    context: String,
    description: String,
}

const REQUIRED_CONTEXT_PREFIX: &'static str = "github/";

#[derive(Debug, Serialize)]
struct ForgejoRepoCreateStatus {
    context: String,
    description: String,
    state: ForgejoCommitStatus,
    target_url: String,
}

pub(crate) async fn relay(
    payload: RelayPayload,
    claims: github::OidcClaims,
    identities: &[Identity],
) -> AppResult<()> {
    if !payload.context.starts_with(REQUIRED_CONTEXT_PREFIX) {
        return Err(AppError::BadRequest(format!(
            "context needs to start with {REQUIRED_CONTEXT_PREFIX}"
        )));
    }
    let sealed = SealedPayload::parse_encoded(payload.sealed, identities)
        .map_err(|_| AppError::BadRequest("invalid sealed".to_owned()))?
        .target;
    sealed.verify(&claims.repository_id())?;

    let github_run_url = claims.run_url();
    let forgejo_status_api = sealed.forgejo_status_api(claims.sha());
    let body = ForgejoRepoCreateStatus {
        context: payload.context,
        description: payload.description,
        state: payload.state,
        target_url: github_run_url,
    };
    let client = reqwest_client()?;
    client
        .post(forgejo_status_api)
        .bearer_auth(sealed.forgejo_token())
        .json(&body)
        .send()
        .await
        .map_err(anyhow::Error::from)?;

    Ok(())
}
