use age::pq::Identity;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

use crate::{
    error::{AppError, AppResult},
    github,
    sealed::SealedPayload,
};

// https://codeberg.org/api/swagger#/repository/repoCreateStatus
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

const REQUIRED_CONTEXT_PREFIX: &str = "github/";
const MAX_CONTEXT_LENGTH: usize = 255;
const MAX_DESCRIPTION_LENGTH: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct RelayContext(String);

impl TryFrom<String> for RelayContext {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !value.starts_with(REQUIRED_CONTEXT_PREFIX) {
            return Err(format!(
                "context needs to start with {REQUIRED_CONTEXT_PREFIX}"
            ));
        }
        if value.len() > MAX_CONTEXT_LENGTH {
            return Err(format!("should be at most {MAX_CONTEXT_LENGTH}"));
        }
        Ok(Self(value))
    }
}

impl From<RelayContext> for String {
    fn from(value: RelayContext) -> Self {
        value.0.to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct RelayDescription(String);

impl TryFrom<String> for RelayDescription {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() > MAX_DESCRIPTION_LENGTH {
            return Err(format!("should be at most {MAX_DESCRIPTION_LENGTH}"));
        }
        Ok(Self(value))
    }
}

impl From<RelayDescription> for String {
    fn from(value: RelayDescription) -> Self {
        value.0.to_string()
    }
}

#[cfg_attr(test, derive(Serialize))]
#[derive(Debug, Deserialize)]
pub(crate) struct RelayPayload {
    sealed: String,
    state: ForgejoCommitStatusState,
    context: RelayContext,
    description: RelayDescription,
}

#[derive(Debug, Serialize)]
pub(crate) struct ForgejoRepoCreateStatus {
    context: String,
    description: String,
    state: ForgejoCommitStatusState,
    target_url: String,
}

pub(crate) async fn relay(
    payload: RelayPayload,
    claims: github::OidcClaims,
    identities: &[Identity],
    http_client: &reqwest::Client,
) -> AppResult<()> {
    let sealed = SealedPayload::parse(payload.sealed, identities)
        .map_err(|_| AppError::BadRequest("invalid sealed".to_owned()))?
        .target;
    sealed.verify(claims.repository_id())?;

    let github_run_url = claims.run_url();
    let forgejo_status_api = sealed.forgejo_status_api(claims.sha());
    let body = ForgejoRepoCreateStatus {
        context: payload.context.0,
        description: payload.description.0,
        state: payload.state,
        target_url: github_run_url,
    };
    http_client
        .post(forgejo_status_api)
        .bearer_auth(sealed.forgejo_token())
        .json(&body)
        .send()
        .await
        .map_err(|e| AppError::BadGateway(e.to_string()))?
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

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::github::OidcClaims;

    use super::*;

    const MOCK_RELAY_CONTEXT: &str = "github/ubuntu-latest/linux-x64";
    const MOCK_RELAY_DESCRIPTION: &str = "description";

    impl RelayPayload {
        pub(crate) fn mock(sealed: String, state: ForgejoCommitStatusState) -> Self {
            Self {
                sealed,
                state,
                context: RelayContext(MOCK_RELAY_CONTEXT.to_owned()),
                description: RelayDescription(MOCK_RELAY_DESCRIPTION.to_owned()),
            }
        }
    }

    impl ForgejoRepoCreateStatus {
        pub(crate) fn mock(state: ForgejoCommitStatusState) -> Self {
            let claims = OidcClaims::mock();
            Self {
                state,
                context: MOCK_RELAY_CONTEXT.to_owned(),
                description: MOCK_RELAY_DESCRIPTION.to_owned(),
                target_url: claims.run_url(),
            }
        }
    }
}
