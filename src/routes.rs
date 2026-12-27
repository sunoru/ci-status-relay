use std::{sync::Arc, time::Duration};

use axum::{
    Form, Json, RequestExt,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::HeaderMap,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use axum_extra::extract::Query;
use reqwest::{StatusCode, header};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize, ser::SerializeMap};
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};
use url::Url;

use crate::{
    error::{AppError, AppResult},
    github, relay,
    sealed::{SealedPayload, SealedTarget},
    state::AppState,
};

const BODY_LIMIT: usize = 1024 * 1024; // 1 MiB
const TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn build_router(state: Arc<AppState>) -> axum::Router {
    axum::Router::new()
        .route("/", get(home))
        .route("/seal", get(seal_form).post(seal))
        .route("/webhook", post(webhook))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer((
            TraceLayer::new_for_http(),
            TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, TIMEOUT),
        ))
        .with_state(state)
}

async fn home() -> &'static str {
    "CI Status Relay"
}

async fn seal_form() -> Html<&'static str> {
    Html(include_str!("./seal.html"))
}

struct JsonOrForm<T>(T);

impl<S, T> FromRequest<S> for JsonOrForm<T>
where
    S: Send + Sync,
    Json<T>: FromRequest<()>,
    Form<T>: FromRequest<()>,
    T: 'static,
{
    type Rejection = Response;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let content_type_header = req.headers().get(axum::http::header::CONTENT_TYPE);
        let content_type = content_type_header.and_then(|value| value.to_str().ok());

        if let Some(content_type) = content_type {
            if content_type.starts_with("application/json") {
                let Json(payload) = req.extract().await.map_err(IntoResponse::into_response)?;
                return Ok(Self(payload));
            }

            if content_type.starts_with("application/x-www-form-urlencoded") {
                let Form(payload) = req.extract().await.map_err(IntoResponse::into_response)?;
                return Ok(Self(payload));
            }
        }

        Err(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response())
    }
}

#[derive(Debug)]
struct SealResponse {
    payload_url: Url,
    secret: SecretString,
}

impl Serialize for SealResponse {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("payload_url", &self.payload_url)?;
        map.serialize_entry("secret", self.secret.expose_secret())?;
        map.end()
    }
}

const PAYLOAD_URL_MAX_LENGTH: usize = 1024;

async fn seal(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    JsonOrForm(target): JsonOrForm<SealedTarget>,
) -> AppResult<Json<SealResponse>> {
    let payload = SealedPayload::new(target);
    let secret = payload.webhook_secret().clone();
    let sealed = payload.seal(state.latest_key())?;
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::BadRequest("host not in header".to_owned()))?;
    let payload_url =
        Url::parse_with_params(&format!("https://{host}/webhook"), [("sealed", &sealed)])
            .map_err(|_| AppError::BadRequest("invalid host".to_owned()))?;
    if payload_url.as_str().len() > PAYLOAD_URL_MAX_LENGTH {
        return Err(AppError::BadRequest(
            "payload URL is too long for GitHub".to_owned(),
        ));
    }
    Ok(SealResponse {
        payload_url,
        secret,
    }
    .into())
}

#[derive(Debug, Deserialize)]
struct WebhookQuery {
    sealed: String,
    #[serde(default, rename = "workflow")]
    allowed_workflows: Vec<String>,
}

async fn webhook(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Query(query): Query<WebhookQuery>,
    body: Bytes,
) -> AppResult<&'static str> {
    let sealed = SealedPayload::parse(query.sealed, state.keys())
        .map_err(|_| AppError::BadRequest("invalid sealed".to_owned()))?;
    let Some(payload) = github::verify_request(sealed.webhook_secret(), &headers, &body)? else {
        return Ok("Ignored");
    };
    if !payload.is_allowed(&query.allowed_workflows) {
        return Ok("Ignored");
    }
    sealed.target.verify(payload.repository_id())?;
    let Some(status) = payload.to_commit_status() else {
        return Ok("Ignored");
    };
    relay::relay(
        &sealed.target,
        payload.head_sha(),
        &status,
        state.http_client(),
    )
    .await?;
    Ok("OK")
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::{Arc, Mutex, MutexGuard};

    use axum::{
        Json,
        body::Body,
        http::{Request, Uri},
    };
    use axum_auth::AuthBearer;
    use http_body_util::BodyExt;
    use reqwest::{StatusCode, header};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use crate::{
        github::tests::{
            MOCK_COMMIT_SHA, MOCK_REPO, MOCK_WORKFLOW_NAME, mock_headers, mock_webhook, sign,
        },
        sealed::{SealedTarget, SealingKey, tests::MOCK_FORGEJO_TOKEN},
        state::AppState,
    };

    const MOCK_FORGEJO_HOST: &str = "forgejo.test.local";
    const MOCK_RELAY_HOST: &str = "relay.test.local";

    #[derive(Debug, PartialEq)]
    struct ReceivedRequest {
        path: String,
        token: String,
        body: Value,
    }

    type Received = Arc<Mutex<Vec<ReceivedRequest>>>;

    impl ReceivedRequest {
        fn mock_success() -> Self {
            Self {
                path: format!("/api/v1/repos/{MOCK_REPO}/statuses/{MOCK_COMMIT_SHA}"),
                token: MOCK_FORGEJO_TOKEN.to_owned(),
                body: json!({
                    "state": "success",
                    "context": "github/Mock Test/test (runner_name)",
                    "description": "Passed",
                    "target_url": "https://github.com/sunoru/ci-status-relay/actions/runs/456/job/123",
                }),
            }
        }
    }

    /// A fake forgejo server. Returns the HTTP client and the vector of received data.
    async fn mock_forgejo(response_status: StatusCode) -> (reqwest::Client, Received) {
        let received = Received::default();
        let log = received.clone();
        let app = axum::Router::new().fallback(
            move |uri: Uri, AuthBearer(token): AuthBearer, Json(body): Json<Value>| async move {
                log.lock().expect("not poisoned").push(ReceivedRequest {
                    path: uri.path().to_owned(),
                    token,
                    body,
                });
                response_status
            },
        );

        let cert =
            rcgen::generate_simple_self_signed([MOCK_FORGEJO_HOST.to_owned()]).expect("valid cert");
        let pem = cert.cert.pem();
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
            pem.clone().into_bytes(),
            cert.signing_key.serialize_pem().into_bytes(),
        )
        .await
        .expect("tls config");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("set_nonblocking");
        let addr = listener.local_addr().expect("valid addr");
        let server = axum_server::from_tcp_rustls(listener, tls).expect("started server");
        tokio::spawn(server.serve(app.into_make_service()));

        let http_client = reqwest::Client::builder()
            .resolve(MOCK_FORGEJO_HOST, addr)
            .tls_certs_only([reqwest::Certificate::from_pem(pem.as_bytes()).expect("valid pem")])
            .build()
            .expect("http client");

        (http_client, received)
    }

    // status code, body content
    async fn post(
        router: &axum::Router,
        uri: &str,
        headers: &[(&str, &str)],
        body: String,
    ) -> (StatusCode, String) {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::HOST, MOCK_RELAY_HOST)
            .header(header::CONTENT_TYPE, "application/json");
        for (k, v) in headers {
            request = request.header(*k, *v);
        }
        let request = request.body(Body::from(body)).expect("valid request");
        let response = router.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let body = String::from_utf8(body.to_vec()).expect("valid utf-8");
        (status, body)
    }

    fn ok(body: &str) -> (StatusCode, String) {
        (StatusCode::OK, body.to_owned())
    }

    struct TestServer {
        router: axum::Router,
        payload_url: Url,
        secret: SecretString,
        received: Received,
    }

    impl TestServer {
        async fn new(forgejo_status: StatusCode) -> Self {
            let (http_client, received) = mock_forgejo(forgejo_status).await;
            let state =
                AppState::new(vec![SealingKey::generate().0], http_client).expect("valid state");
            let router = build_router(Arc::new(state));
            // Seal
            let target =
                SealedTarget::mock_custom("forgejo_url", &format!("https://{MOCK_FORGEJO_HOST}"))
                    .expect("valid target");
            let (status, seal_response) = post(
                &router,
                "/seal",
                &[],
                serde_json::to_string(&target).expect("serializable"),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let seal_response = serde_json::from_str::<Value>(&seal_response).expect("valid json");
            let seal_response = seal_response.as_object().expect("object");
            let payload_url: Url = seal_response
                .get("payload_url")
                .expect("has payload_url")
                .as_str()
                .expect("str")
                .parse()
                .expect("valid url");
            assert!(payload_url.as_str().len() <= PAYLOAD_URL_MAX_LENGTH);
            let sealed = payload_url
                .query_pairs()
                .find(|(k, _)| k == "sealed")
                .expect("has sealed in query")
                .1;
            let secret = seal_response
                .get("secret")
                .expect("has secret")
                .as_str()
                .expect("str");
            assert!(!sealed.is_empty());
            assert!(!secret.is_empty());
            Self {
                router,
                payload_url,
                secret: SecretString::from(secret),
                received,
            }
        }

        async fn send(&self, webhook: &Value) -> (StatusCode, String) {
            let body = webhook.to_string();
            let signature = sign(&self.secret, body.as_bytes());
            let headers = mock_headers("workflow_job", Some(&signature));
            post(&self.router, self.payload_url.as_str(), &headers, body).await
        }

        async fn send_success(&self) -> (StatusCode, String) {
            self.send(&mock_webhook("completed", Some("success"))).await
        }

        fn lock_received(&self) -> MutexGuard<'_, Vec<ReceivedRequest>> {
            self.received.lock().expect("not poinsoned")
        }
    }

    #[tokio::test]
    async fn workflow() {
        let server = TestServer::new(StatusCode::CREATED).await;
        assert_eq!(server.send_success().await, ok("OK"));
        let received = server.received.lock().expect("not poisoned");
        assert_eq!(received.as_slice(), [ReceivedRequest::mock_success()]);
    }

    #[tokio::test]
    async fn filtered() {
        let mut server = TestServer::new(StatusCode::CREATED).await;
        server
            .payload_url
            .query_pairs_mut()
            .append_pair("workflow", "Other");
        assert_eq!(server.send_success().await, ok("Ignored"));
        assert!(server.lock_received().is_empty());

        server
            .payload_url
            .query_pairs_mut()
            .append_pair("workflow", MOCK_WORKFLOW_NAME);
        assert_eq!(server.send_success().await, ok("OK"));
        assert_eq!(
            server.lock_received().as_slice(),
            [ReceivedRequest::mock_success()]
        );
    }

    #[tokio::test]
    async fn ignored_action() {
        let server = TestServer::new(StatusCode::CREATED).await;
        let response = server.send(&mock_webhook("unknown_action", None)).await;
        assert_eq!(response, ok("Ignored"));
        assert!(server.lock_received().is_empty());
    }

    #[tokio::test]
    async fn reject_invalid_repo_id() {
        let server = TestServer::new(StatusCode::CREATED).await;
        let mut webhook = mock_webhook("completed", Some("success"));
        webhook["repository"]["id"] = 123.into();
        assert_eq!(server.send(&webhook).await.0, StatusCode::BAD_REQUEST);
        assert!(server.lock_received().is_empty());
    }

    #[tokio::test]
    async fn reject_invalid_secret() {
        let mut server = TestServer::new(StatusCode::CREATED).await;
        server.secret = "wrong".into();
        assert_eq!(server.send_success().await.0, StatusCode::UNAUTHORIZED);
        assert!(server.lock_received().is_empty());
    }

    #[tokio::test]
    async fn truncate_name_too_long() {
        let server = TestServer::new(StatusCode::CREATED).await;
        let mut webhook = mock_webhook("completed", Some("success"));
        // Use a non-ascii unicode character to ensure it's not truncated in the middle of a character.
        webhook["workflow_job"]["name"] = "烫".repeat(100).into();
        assert_eq!(server.send(&webhook).await.0, StatusCode::OK);
        assert_eq!(server.lock_received().len(), 1);
    }

    #[tokio::test]
    async fn forgejo_error() {
        for (forgejo_status, expected_status) in [
            (StatusCode::UNAUTHORIZED, StatusCode::BAD_REQUEST),
            (StatusCode::NOT_FOUND, StatusCode::BAD_REQUEST),
            (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_GATEWAY),
            (StatusCode::FOUND, StatusCode::BAD_REQUEST),
        ] {
            let server = TestServer::new(forgejo_status).await;
            let (status, _) = server.send_success().await;
            assert_eq!(status, expected_status, "forgejo returned {forgejo_status}");
            assert_eq!(server.lock_received().len(), 1);
        }
    }
}
