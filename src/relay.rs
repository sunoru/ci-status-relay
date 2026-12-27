use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

use crate::{
    error::{AppError, AppResult},
    sealed::SealedTarget,
};

// https://codeberg.org/api/swagger#/repository/repoCreateStatus
#[cfg_attr(test, derive(PartialEq))]
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ForgejoCommitStatusState {
    Pending,
    Success,
    Error,
    Failure,
    Warning,
    Skipped,
}

const MAX_CONTEXT_LENGTH: usize = 255;
const MAX_DESCRIPTION_LENGTH: usize = 32;

#[derive(Debug, Serialize)]
pub(crate) struct ForgejoCommitStatus {
    context: String,
    description: String,
    state: ForgejoCommitStatusState,
    target_url: String,
}

fn truncate_to_boundary(s: &mut String, len: usize) {
    s.truncate(s.floor_char_boundary(len));
}

impl ForgejoCommitStatus {
    pub(crate) fn new(
        mut context: String,
        mut description: String,
        state: ForgejoCommitStatusState,
        target_url: String,
    ) -> Self {
        truncate_to_boundary(&mut context, MAX_CONTEXT_LENGTH);
        truncate_to_boundary(&mut description, MAX_DESCRIPTION_LENGTH);
        Self {
            context,
            description,
            state,
            target_url,
        }
    }
}

pub(crate) async fn relay(
    target: &SealedTarget,
    commit_sha: &str,
    status: &ForgejoCommitStatus,
    http_client: &reqwest::Client,
) -> AppResult<()> {
    let response = http_client
        .post(target.forgejo_status_api(commit_sha))
        .bearer_auth(target.forgejo_token())
        .json(&status)
        .send()
        .await
        .map_err(|e| AppError::BadGateway(format!("{:#}", anyhow::Error::from(e))))?
        .error_for_status()
        .map_err(|e| match e.status().expect("has status code") {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                AppError::BadRequest("forgejo rejected the token".to_owned())
            }
            StatusCode::NOT_FOUND => {
                AppError::BadRequest("forgejo repo or commit not found".to_owned())
            }
            _ => AppError::BadGateway(e.to_string()),
        })?;
    // Cover for 3xx codes
    if !response.status().is_success() {
        return Err(AppError::BadRequest("invalid forgejo instance".to_owned()));
    }

    Ok(())
}
