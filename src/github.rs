use std::time::Duration;

use anyhow::anyhow;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde::{Deserialize, Serialize};
use tokio::{sync::RwLock, time::Instant};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct OidcClaims {
    sha: String,
    repository: String,
    repository_id: String,
    run_id: String,
    run_attempt: String,
}

struct JwksCache {
    jwks: JwkSet,
    last_fetched_at: Instant,
}

pub(crate) struct OidcVerifier {
    http_client: reqwest::Client,
    jwks_cache: RwLock<JwksCache>,
}

const JWT_ALGORITHM: Algorithm = Algorithm::RS256;
const JWT_ISSUER: &str = "https://token.actions.githubusercontent.com";
const JWT_AUDIENCE: &str = "ci-status-relay";
const JWT_REQUIRED_SPEC_CLAIMS: [&str; 3] = ["aud", "iss", "exp"];
const JWT_LEEWAY: u64 = 60; // 1 min

fn jwt_validation() -> Validation {
    let mut v = Validation::new(JWT_ALGORITHM);
    v.set_issuer(&[JWT_ISSUER]);
    v.set_audience(&[JWT_AUDIENCE]);
    v.set_required_spec_claims(&JWT_REQUIRED_SPEC_CLAIMS);
    v.leeway = JWT_LEEWAY;
    v
}

const JWKS_URL: &str = "https://token.actions.githubusercontent.com/.well-known/jwks";

async fn fetch_jwks(http_client: &reqwest::Client) -> Result<JwkSet, reqwest::Error> {
    http_client
        .get(JWKS_URL)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
}

const FETCH_INTERVAL: Duration = Duration::from_mins(1); // Fetch at most once per minute.

impl JwksCache {
    async fn refetch(&mut self, http_client: &reqwest::Client) -> anyhow::Result<()> {
        if self.last_fetched_at.elapsed() > FETCH_INTERVAL {
            // `last_fetched_at` needs to set before `jwks` for cases where github is down.
            self.last_fetched_at = Instant::now();
            self.jwks = fetch_jwks(http_client).await?;
        }
        Ok(())
    }

    async fn new(http_client: &reqwest::Client) -> anyhow::Result<Self> {
        Ok(JwksCache {
            jwks: fetch_jwks(http_client).await?,
            last_fetched_at: Instant::now(),
        })
    }
}

impl OidcVerifier {
    pub(crate) async fn from_github(http_client: &reqwest::Client) -> anyhow::Result<Self> {
        let jwks_cache = RwLock::new(JwksCache::new(http_client).await?);
        Ok(Self {
            http_client: http_client.clone(), // It's an `Arc` under the hood
            jwks_cache,
        })
    }

    // Not `find_jwk` so we can avoid cloning `Jwk`s.
    async fn find_decoding_key(&self, kid: &str) -> anyhow::Result<DecodingKey> {
        if let Some(jwk) = self.jwks_cache.read().await.jwks.find(kid) {
            return Ok(DecodingKey::from_jwk(jwk)?);
        }
        let mut cache = self.jwks_cache.write().await;
        // Another request may have refetched during waiting for the lock.
        if cache.jwks.find(kid).is_none() {
            cache.refetch(&self.http_client).await?;
        }
        let jwk = cache
            .jwks
            .find(kid)
            .ok_or_else(|| anyhow!("kid {kid} not found"))?;
        Ok(DecodingKey::from_jwk(jwk)?)
    }

    pub(crate) async fn verify(&self, jwt: &str) -> anyhow::Result<OidcClaims> {
        let header = jsonwebtoken::decode_header(jwt)?;
        let kid = header
            .kid
            .ok_or_else(|| anyhow!("header should have kid"))?;
        let key = self.find_decoding_key(&kid).await?;
        let validation = jwt_validation();
        let claims = jsonwebtoken::decode::<OidcClaims>(jwt, &key, &validation)?.claims;
        Ok(claims)
    }
}

impl OidcClaims {
    pub(crate) fn repository_id(&self) -> &str {
        &self.repository_id
    }

    pub(crate) fn run_url(&self) -> String {
        format!(
            "https://github.com/{}/actions/runs/{}/attempts/{}",
            self.repository, self.run_id, self.run_attempt
        )
    }

    pub(crate) fn sha(&self) -> &str {
        &self.sha
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fmt::Debug;

    use crate::sealed::tests::MOCK_REPO_ID;

    use super::*;

    use jsonwebtoken::{EncodingKey, Header, jwk::Jwk};
    use serde_json::json;

    pub(crate) const MOCK_KID: &str = "testkid";
    pub(crate) const MOCK_COMMIT_SHA: &str = "abc";
    pub(crate) const MOCK_REPO: &str = "sunoru/ci-status-relay";

    pub(crate) struct TestIssuer {
        key: EncodingKey,
    }

    impl TestIssuer {
        pub(crate) fn new() -> Self {
            let pem = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
                .expect("generated")
                .serialize_pem();
            Self {
                key: EncodingKey::from_rsa_pem(pem.as_bytes()).expect("valid pem"),
            }
        }

        pub(crate) fn verifier(&self) -> OidcVerifier {
            let mut jwk = Jwk::from_encoding_key(&self.key, JWT_ALGORITHM).expect("valid key");
            jwk.common.key_id = Some(MOCK_KID.to_owned());
            OidcVerifier {
                http_client: reqwest::Client::new(), // not used
                jwks_cache: RwLock::new(JwksCache {
                    jwks: JwkSet { keys: vec![jwk] },
                    last_fetched_at: Instant::now(),
                }),
            }
        }

        pub(crate) fn sign(&self, kid: &str, claims: &serde_json::Value) -> String {
            let mut header = Header::new(JWT_ALGORITHM);
            header.kid = Some(kid.to_owned());
            jsonwebtoken::encode(&header, claims, &self.key).expect("signed")
        }
    }

    impl OidcClaims {
        pub(crate) fn mock_json() -> serde_json::Value {
            json!({
                "iss": JWT_ISSUER,
                "aud": JWT_AUDIENCE,
                "exp": jsonwebtoken::get_current_timestamp() + 300,
                "sha": MOCK_COMMIT_SHA,
                "repository": MOCK_REPO,
                "repository_id": &MOCK_REPO_ID.to_string(),
                "run_id": "123",
                "run_attempt": "1",
            })
        }
    }

    async fn verify_claims(
        issuer: &TestIssuer,
        claims_value: serde_json::Value,
    ) -> anyhow::Result<OidcClaims> {
        let jwt = issuer.sign(MOCK_KID, &claims_value);
        issuer.verifier().verify(&jwt).await
    }

    #[tokio::test]
    async fn verify() {
        let issuer = TestIssuer::new();
        let claims = verify_claims(&issuer, OidcClaims::mock_json())
            .await
            .expect("verify");
        assert_eq!(claims.repository_id(), MOCK_REPO_ID.to_string());
        assert_eq!(
            claims.run_url(),
            "https://github.com/sunoru/ci-status-relay/actions/runs/123/attempts/1"
        );
        assert_eq!(claims.sha(), MOCK_COMMIT_SHA);
    }

    async fn check_invalid_claims<T: Debug + Serialize + ?Sized>(
        issuer: &TestIssuer,
        key: &str,
        value: &T,
    ) {
        let mut claims_json = OidcClaims::mock_json();
        let v = claims_json
            .as_object_mut()
            .expect("is an object")
            .get_mut(key)
            .expect("key exists");
        *v = serde_json::to_value(value).expect("serializable");
        assert!(
            verify_claims(issuer, claims_json).await.is_err(),
            "{key} = {value:?} should be invalid"
        )
    }

    #[tokio::test]
    async fn verify_invalid() {
        let issuer = TestIssuer::new();

        for (key, value) in [
            ("iss", "https://other-issuer.com"),
            ("aud", "other-audience"),
        ] {
            check_invalid_claims(&issuer, key, value).await;
        }
        check_invalid_claims(&issuer, "exp", &serde_json::Value::Null).await;
        check_invalid_claims(
            &issuer,
            "exp",
            &(jsonwebtoken::get_current_timestamp() - 100),
        )
        .await;
    }

    #[tokio::test]
    async fn wrong_signature_or_kid() {
        let issuer1 = TestIssuer::new();
        let issuer2 = TestIssuer::new();
        let claims = OidcClaims::mock_json();
        let jwt = issuer2.sign(MOCK_KID, &claims);
        assert!(
            issuer1.verifier().verify(&jwt).await.is_err(),
            "not signed by self"
        );
        let jwt = issuer1.sign("other-kid", &claims);
        assert!(
            issuer1.verifier().verify(&jwt).await.is_err(),
            "unknown kid"
        );
    }
}
