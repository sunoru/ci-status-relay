use anyhow::anyhow;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct OidcClaims {
    sha: String,
    repository: String,
    repository_id: String,
    run_id: String,
    run_attempt: String,
}

pub(crate) struct OidcVerifier {
    jwks: JwkSet,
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

impl OidcVerifier {
    pub(crate) fn new(jwks: JwkSet) -> Self {
        Self { jwks }
    }

    pub(crate) async fn from_github(http_client: &reqwest::Client) -> anyhow::Result<Self> {
        Ok(Self::new(fetch_jwks(http_client).await?))
    }

    pub(crate) fn verify(&self, jwt: &str) -> anyhow::Result<OidcClaims> {
        let header = jsonwebtoken::decode_header(jwt)?;
        let kid = header
            .kid
            .ok_or_else(|| anyhow!("header should have kid"))?;
        let jwk = self
            .jwks
            .find(&kid)
            .ok_or_else(|| anyhow!("kid should be in jwks"))?;
        let key = DecodingKey::from_jwk(jwk)?;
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
            OidcVerifier::new(JwkSet { keys: vec![jwk] })
        }

        pub(crate) fn sign(&self, kid: &str, claims: &serde_json::Value) -> String {
            let mut header = Header::new(JWT_ALGORITHM);
            header.kid = Some(kid.to_owned());
            jsonwebtoken::encode(&header, claims, &self.key).expect("signed")
        }
    }

    impl OidcClaims {
        pub(crate) fn mock() -> Self {
            Self {
                sha: MOCK_COMMIT_SHA.to_owned(),
                repository: MOCK_REPO.to_owned(),
                repository_id: MOCK_REPO_ID.to_string(),
                run_id: "123".to_owned(),
                run_attempt: "1".to_owned(),
            }
        }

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

    fn verify_claims(
        issuer: &TestIssuer,
        claims_value: serde_json::Value,
    ) -> anyhow::Result<OidcClaims> {
        let jwt = issuer.sign(MOCK_KID, &claims_value);
        issuer.verifier().verify(&jwt)
    }

    #[test]
    fn verify() {
        let issuer = TestIssuer::new();
        let claims = verify_claims(&issuer, OidcClaims::mock_json()).expect("verify");
        assert_eq!(claims.repository_id(), MOCK_REPO_ID.to_string());
        assert_eq!(
            claims.run_url(),
            "https://github.com/sunoru/ci-status-relay/actions/runs/123/attempts/1"
        );
        assert_eq!(claims.sha(), MOCK_COMMIT_SHA);
    }

    fn check_invalid_claims<T: Debug + Serialize + ?Sized>(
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
            verify_claims(issuer, claims_json).is_err(),
            "{key} = {value:?} should be invalid"
        )
    }

    #[test]
    fn verify_invalid() {
        let issuer = TestIssuer::new();

        for (key, value) in [
            ("iss", "https://other-issuer.com"),
            ("aud", "other-audience"),
        ] {
            check_invalid_claims(&issuer, key, value);
        }
        check_invalid_claims(&issuer, "exp", &serde_json::Value::Null);
        check_invalid_claims(
            &issuer,
            "exp",
            &(jsonwebtoken::get_current_timestamp() - 100),
        );
    }

    #[test]
    fn wrong_signature_or_kid() {
        let issuer1 = TestIssuer::new();
        let issuer2 = TestIssuer::new();
        let claims = OidcClaims::mock_json();
        let jwt = issuer2.sign(MOCK_KID, &claims);
        assert!(
            issuer1.verifier().verify(&jwt).is_err(),
            "not signed by self"
        );
        let jwt = issuer1.sign("other-kid", &claims);
        assert!(issuer1.verifier().verify(&jwt).is_err(), "unknown kid");
    }
}
