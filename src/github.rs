use axum::http::HeaderMap;
use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::Sha256;

use crate::{
    error::{AppError, AppResult},
    relay::{ForgejoCommitStatus, ForgejoCommitStatusState},
};

fn verify_signature(secret: &SecretString, body: &[u8], signature: &str) -> anyhow::Result<()> {
    let key = secret.expose_secret().as_bytes();
    let expected = hex::decode(signature)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key)?;
    mac.update(body);
    mac.verify_slice(&expected)?;
    Ok(())
}

// For webhook payload, only useful fields are defined here.

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WebhookAction {
    Queued,
    Waiting,
    InProgress,
    Completed,
    #[allow(unused)]
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WorkflowConclusion {
    Success,
    Failure,
    Cancelled,
    Skipped,
    Neutral,
    TimedOut,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Deserialize)]
struct WorkflowJobStep {
    number: u32,
    status: String,
}

#[derive(Debug, Deserialize)]
struct WorkflowJob {
    workflow_name: Option<String>,
    head_sha: String,
    html_url: String,
    conclusion: Option<WorkflowConclusion>,
    name: String,
    #[serde(default)]
    steps: Vec<WorkflowJobStep>,
}

#[derive(Debug, Deserialize)]
struct Repository {
    id: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct WebhookPayload {
    action: WebhookAction,
    workflow_job: WorkflowJob,
    repository: Repository,
}

const ALLOWED_GITHUB_EVENT: &str = "workflow_job";
const HEADER_EVENT: &str = "X-Github-Event";
const HEADER_SIGNATURE: &str = "X-Hub-Signature-256";
const SIGNATURE_PREFIX: &str = "sha256=";

impl WebhookPayload {
    fn is_first_step_running(&self) -> bool {
        self.workflow_job
            .steps
            .iter()
            .any(|step| step.number == 1 && step.status == "in_progress")
    }

    /// Returns (status, description). `None` means ignore.
    fn to_state_description(&self) -> Option<(ForgejoCommitStatusState, &str)> {
        use ForgejoCommitStatusState::*;
        match self.action {
            WebhookAction::Queued | WebhookAction::Waiting => Some((Pending, "Pending")),
            WebhookAction::Completed => Some(match &self.workflow_job.conclusion {
                Some(WorkflowConclusion::Success) => (Success, "Passed"),
                Some(WorkflowConclusion::Failure) => (Failure, "Failed"),
                Some(WorkflowConclusion::Cancelled) => (Error, "Cancelled"),
                Some(WorkflowConclusion::Skipped) => (Skipped, "Skipped"),
                Some(WorkflowConclusion::Neutral) => (Skipped, "Neutral"),
                Some(WorkflowConclusion::TimedOut) => (Failure, "Timed out"),
                Some(WorkflowConclusion::Unknown(conclusion)) => (Error, conclusion),
                None => (Error, "unknown"), // is usually unreachable
            }),
            WebhookAction::InProgress if self.is_first_step_running() => {
                Some((Pending, "Has started running"))
            }
            WebhookAction::InProgress => None,
            WebhookAction::Unknown(_) => None, // ignore
        }
    }

    pub(crate) fn to_commit_status(&self) -> Option<ForgejoCommitStatus> {
        let (state, description) = self.to_state_description()?;
        let workflow_name = self
            .workflow_job
            .workflow_name
            .clone()
            .map_or_default(|s| format!("{s}/"));
        let name = self.workflow_job.name.clone();
        let context = format!("github/{workflow_name}{name}");
        let description = description.to_owned();
        let target_url = self.workflow_job.html_url.clone();
        Some(ForgejoCommitStatus::new(
            context,
            description,
            state,
            target_url,
        ))
    }

    pub(crate) fn is_allowed(&self, allowed_workflows: &[String]) -> bool {
        allowed_workflows.is_empty()
            || self
                .workflow_job
                .workflow_name
                .as_ref()
                .is_some_and(|name| allowed_workflows.contains(name))
    }

    pub(crate) fn repository_id(&self) -> u64 {
        self.repository.id
    }

    pub(crate) fn head_sha(&self) -> &str {
        &self.workflow_job.head_sha
    }
}

pub(crate) fn verify_request(
    secret: &SecretString,
    headers: &HeaderMap,
    body: &[u8],
) -> AppResult<Option<WebhookPayload>> {
    let signature = headers
        .get(HEADER_SIGNATURE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::Unauthorized("No signature".to_owned()))?;
    let signature = signature
        .strip_prefix(SIGNATURE_PREFIX)
        .ok_or_else(|| AppError::BadRequest("unknown signature".to_owned()))?;
    verify_signature(secret, body, signature)
        .map_err(|_| AppError::Unauthorized("cannot verify request".to_owned()))?;
    if headers.get(HEADER_EVENT).and_then(|v| v.to_str().ok()) != Some(ALLOWED_GITHUB_EVENT) {
        return Ok(None);
    }
    let payload: WebhookPayload = serde_json::from_slice(body)
        .map_err(|_| AppError::BadRequest("invalid payload".to_owned()))?;
    Ok(Some(payload))
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::sealed::tests::MOCK_REPO_ID;

    use super::*;

    use axum::http::HeaderValue;
    use serde_json::json;

    pub(crate) const MOCK_COMMIT_SHA: &str =
        "ed03a18becb6ce2064b621b1423f12f3214f52b3424f909a4d957fb019b357c4";
    pub(crate) const MOCK_REPO: &str = "sunoru/ci-status-relay";
    pub(crate) const MOCK_WORKFLOW_NAME: &str = "Mock Test";

    pub(crate) fn mock_headers<'a>(
        event_name: &'a str,
        signature: Option<&'a str>,
    ) -> Vec<(&'static str, &'a str)> {
        let mut headers = vec![(HEADER_EVENT, event_name)];
        if let Some(signature) = signature {
            headers.push((HEADER_SIGNATURE, signature));
        }
        headers
    }
    pub(crate) fn mock_header_map(event_name: &str, signature: Option<&str>) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in mock_headers(event_name, signature) {
            map.insert(k, HeaderValue::from_str(v).expect("valid header value"));
        }
        map
    }

    pub(crate) fn sign(secret: &SecretString, body: &[u8]) -> String {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(secret.expose_secret().as_bytes()).expect("valid key");
        mac.update(body);
        format!(
            "{SIGNATURE_PREFIX}{}",
            hex::encode(mac.finalize().into_bytes())
        )
    }

    pub(crate) fn mock_webhook(action: &str, conclusion: Option<&str>) -> serde_json::Value {
        json!({
            "action": action,
            "workflow_job": {
                // These IDs won't be used
                "id": 123,
                "run_id": 456,

                "workflow_name": MOCK_WORKFLOW_NAME,
                "head_sha": MOCK_COMMIT_SHA,
                "html_url": "https://github.com/sunoru/ci-status-relay/actions/runs/456/job/123",
                "conclusion": conclusion,
                "name": "test (runner_name)",
            },
            "repository": {
                "id": MOCK_REPO_ID
            }
        })
    }

    #[test]
    fn signature() {
        // https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
        let secret = SecretString::from("It's a Secret to Everybody");
        let payload = "Hello, World!";
        let body = payload.as_bytes();
        let signature = "757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

        assert!(verify_signature(&secret, body, signature).is_ok());
        assert_eq!(
            sign(&secret, body),
            format!("{SIGNATURE_PREFIX}{signature}")
        );
        assert!(verify_signature(&secret, "wrong body".as_bytes(), signature).is_err());
        assert!(verify_signature(&SecretString::from("unknown secret"), body, signature).is_err());

        let mut signature_replaced_one = signature.to_owned();
        signature_replaced_one.replace_range(0..1, "a");
        assert!(verify_signature(&secret, body, &signature_replaced_one).is_err());

        assert!(verify_signature(&secret, body, "not hex").is_err());
        assert!(verify_signature(&secret, body, "").is_err());
    }

    #[test]
    fn request_verification() {
        let secret = SecretString::from("It's a Secret to Everybody");
        let payload = mock_webhook("completed", Some("success"));
        let body = serde_json::to_string(&payload).expect("serializable");
        let signature = sign(&secret, body.as_bytes());
        assert!(matches!(
            verify_request(
                &secret,
                &mock_header_map("workflow_job", Some(&signature)),
                body.as_bytes()
            ),
            Ok(Some(_))
        ));
        assert!(matches!(
            verify_request(
                &secret,
                &mock_header_map("ping", Some(&signature)),
                body.as_bytes()
            ),
            Ok(None)
        ));
        assert!(matches!(
            verify_request(&secret, &mock_header_map("ping", None), body.as_bytes()),
            Err(AppError::Unauthorized(_))
        ));
        assert!(matches!(
            verify_request(
                &secret,
                &mock_header_map("workflow_job", None),
                body.as_bytes()
            ),
            Err(AppError::Unauthorized(_))
        ));
        assert!(matches!(
            verify_request(
                &secret,
                &mock_header_map("workflow_job", Some(&signature[SIGNATURE_PREFIX.len()..])),
                body.as_bytes()
            ),
            Err(AppError::BadRequest(_))
        ));
        let invalid_body = "invalid payload";
        assert!(matches!(
            verify_request(
                &secret,
                &mock_header_map(
                    "workflow_job",
                    Some(&sign(&secret, invalid_body.as_bytes()))
                ),
                invalid_body.as_bytes()
            ),
            Err(AppError::BadRequest(_))
        ));
        let wrong_signature = sign(&SecretString::from("other secret"), body.as_bytes());
        for event in ["workflow_job", "ping"] {
            assert!(
                matches!(
                    verify_request(
                        &secret,
                        &mock_header_map(event, Some(&wrong_signature)),
                        body.as_bytes()
                    ),
                    Err(AppError::Unauthorized(_))
                ),
                "{event}"
            );
        }
    }

    #[test]
    fn to_relay_status() {
        use ForgejoCommitStatusState::*;
        for (action, conclusion, expected) in [
            ("queued", None, Some((Pending, "Pending"))),
            ("in_progress", None, None),
            ("completed", Some("success"), Some((Success, "Passed"))),
            (
                "completed",
                Some("something_new"),
                Some((Error, "something_new")),
            ),
            ("something_new", None, None),
            ("waiting", None, Some((Pending, "Pending"))),
            ("completed", Some("failure"), Some((Failure, "Failed"))),
            ("completed", Some("cancelled"), Some((Error, "Cancelled"))),
            ("completed", Some("skipped"), Some((Skipped, "Skipped"))),
            ("completed", Some("neutral"), Some((Skipped, "Neutral"))),
            ("completed", Some("timed_out"), Some((Failure, "Timed out"))),
            ("completed", None, Some((Error, "unknown"))),
        ] {
            let payload: WebhookPayload =
                serde_json::from_value(mock_webhook(action, conclusion)).expect("valid payload");
            assert_eq!(
                payload.to_state_description(),
                expected,
                "{action} {conclusion:?}"
            );
        }

        let mut webhook = mock_webhook("in_progress", None);
        webhook["workflow_job"]["steps"] = json!([{"number": 1, "status": "in_progress"}]);
        let payload: WebhookPayload = serde_json::from_value(webhook).expect("valid payload");
        assert_eq!(
            payload.to_state_description(),
            Some((Pending, "Has started running")),
            "in_progress for the first time"
        );
    }
}
