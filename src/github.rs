use anyhow::anyhow;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde::{Deserialize, Serialize};

use crate::utils::reqwest_client;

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
const JWT_ISSUER: &'static str = "https://token.actions.githubusercontent.com";
const JWT_AUDIENCE: &'static str = "ci-status-relay";
const JWT_REQUIRED_SPEC_CLAIMS: [&'static str; 3] = ["aud", "iss", "exp"];
const JWT_LEEWAY: u64 = 60; // 1 min

fn jwt_validation() -> Validation {
    let mut v = Validation::new(JWT_ALGORITHM);
    v.set_issuer(&[JWT_ISSUER]);
    v.set_audience(&[JWT_AUDIENCE]);
    v.set_required_spec_claims(&JWT_REQUIRED_SPEC_CLAIMS);
    v.leeway = JWT_LEEWAY;
    v
}

const JWKS_URL: &'static str = "https://token.actions.githubusercontent.com/.well-known/jwks";

async fn fetch_jwks(client: &reqwest::Client) -> Result<JwkSet, reqwest::Error> {
    client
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

    pub(crate) async fn from_github() -> anyhow::Result<Self> {
        let client = reqwest_client()?;
        Ok(Self::new(fetch_jwks(&client).await?))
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
            "https://github.com/{}/actions/runs/{}/attemps/{}",
            self.repository, self.run_id, self.run_attempt
        )
    }

    pub(crate) fn sha(&self) -> &str {
        &self.sha
    }
}
