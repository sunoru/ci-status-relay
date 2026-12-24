use std::{sync::Arc, time::Duration};

use axum::{
    Form, Json, RequestExt,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use axum_auth::AuthBearer;
use reqwest::StatusCode;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};
use tracing::debug;

use crate::{
    error::{AppError, AppResult},
    relay::RelayPayload,
    sealed::{SealedPayload, SealedTarget},
    state::AppState,
};

const BODY_LIMIT: usize = 16 * 1024; // 16 KiB
const TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn build_router(state: Arc<AppState>) -> axum::Router {
    axum::Router::new()
        .route("/", get(home).post(relay))
        .route("/seal", get(seal_form).post(seal))
        .route("/recipient", get(get_recipient))
        .layer(DefaultBodyLimit::max(BODY_LIMIT)) // 16 KiB
        .layer((
            TraceLayer::new_for_http(),
            TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, TIMEOUT),
        ))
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
        .await
        .map_err(|e| {
            debug!("JWT verification failed: {e:#}");
            AppError::Unauthorized("invalid token".to_owned())
        })?;
    crate::relay::relay(payload, claims, state.identities(), state.http_client()).await?;
    Ok("OK")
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

async fn seal(
    State(state): State<Arc<AppState>>,
    JsonOrForm(target): JsonOrForm<SealedTarget>,
) -> AppResult<String> {
    let payload = SealedPayload::new(target);
    Ok(payload.seal(state.recipient())?)
}

async fn get_recipient(State(state): State<Arc<AppState>>) -> String {
    state.recipient().to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use age::pq::Identity;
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
        github::{
            OidcClaims,
            tests::{MOCK_COMMIT_SHA, MOCK_KID, MOCK_REPO, TestIssuer},
        },
        routes::build_router,
        sealed::{SealedTarget, tests::MOCK_FORGEJO_TOKEN},
        state::AppState,
    };

    const MOCK_FORGEJO_HOST: &str = "forgejo.test.local";
    const MOCK_RELAY_CONTEXT: &str = "github/ubuntu-latest/linux-x64";
    const MOCK_RELAY_DESCRIPTION: &str = "description";

    #[derive(Debug, PartialEq)]
    struct ReceivedRequest {
        path: String,
        token: String,
        body: Value,
    }

    type Received = Arc<Mutex<Vec<ReceivedRequest>>>;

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
        token: &str,
        body: Value,
    ) -> (StatusCode, String) {
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .expect("valid request");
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

    async fn seal_and_relay(
        jwt: String,
        issuer: &TestIssuer,
        response_status: StatusCode,
    ) -> (StatusCode, Received) {
        let (http_client, received) = mock_forgejo(response_status).await;
        let state = AppState::new(vec![Identity::generate()], http_client, issuer.verifier())
            .expect("valid state");
        let router = build_router(Arc::new(state));

        // Seal
        let target =
            SealedTarget::mock_custom("forgejo_url", &format!("https://{MOCK_FORGEJO_HOST}"))
                .expect("valid target");
        let (status, sealed) = post(
            &router,
            "/seal",
            "",
            serde_json::to_value(target).expect("serializable"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!sealed.is_empty());

        // Relay
        let (status, _) = post(
            &router,
            "/",
            &jwt,
            json!({
                "sealed": sealed,
                "state": "success",
                "context": MOCK_RELAY_CONTEXT,
                "description": MOCK_RELAY_DESCRIPTION,
            }),
        )
        .await;

        (status, received)
    }

    #[tokio::test]
    async fn workflow() {
        let issuer = TestIssuer::new();
        let claims = OidcClaims::mock_json();
        let jwt = issuer.sign(MOCK_KID, &claims);
        let (status, received) = seal_and_relay(jwt.clone(), &issuer, StatusCode::CREATED).await;
        assert_eq!(status, StatusCode::OK);
        let received = received.lock().expect("not poisoned");
        let r = ReceivedRequest {
            path: format!("/api/v1/repos/{MOCK_REPO}/statuses/{MOCK_COMMIT_SHA}"),
            token: MOCK_FORGEJO_TOKEN.to_owned(),
            body: json!({
                "state": "success",
                "context": MOCK_RELAY_CONTEXT,
                "description": MOCK_RELAY_DESCRIPTION,
                "target_url": "https://github.com/sunoru/ci-status-relay/actions/runs/123/attempts/1",
            }),
        };
        assert_eq!(received.as_slice(), [r]);
    }

    #[tokio::test]
    async fn reject_invalid_repo_id() {
        let issuer = TestIssuer::new();
        let mut claims = OidcClaims::mock_json();
        claims["repository_id"] = "123".into();
        let jwt = issuer.sign(MOCK_KID, &claims);
        let (status, received) = seal_and_relay(jwt.clone(), &issuer, StatusCode::CREATED).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(received.lock().expect("not poisoned").is_empty());
    }

    #[tokio::test]
    async fn reject_invalid_jwt() {
        let issuer = TestIssuer::new();
        let jwt = "invalid-jwt";
        let (status, received) = seal_and_relay(jwt.to_owned(), &issuer, StatusCode::CREATED).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(received.lock().expect("not poisoned").is_empty());
    }

    #[tokio::test]
    async fn forgejo_error() {
        let issuer = TestIssuer::new();
        let claims = OidcClaims::mock_json();
        let jwt = issuer.sign(MOCK_KID, &claims);
        for (forgejo_status, expected_status) in [
            (StatusCode::UNAUTHORIZED, StatusCode::BAD_REQUEST),
            (StatusCode::NOT_FOUND, StatusCode::BAD_REQUEST),
            (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_GATEWAY),
            (StatusCode::FOUND, StatusCode::BAD_REQUEST),
        ] {
            let (status, received) = seal_and_relay(jwt.clone(), &issuer, forgejo_status).await;
            assert_eq!(status, expected_status, "forgejo returned {forgejo_status}");
            assert_eq!(received.lock().expect("not poisoned").len(), 1);
        }
    }
}
