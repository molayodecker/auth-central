use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::Config;
use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub sub: String,
    pub email: String,
    pub iss: String,
    pub aud: String,
    pub roles: Vec<String>,
    pub exp: i64,
    pub iat: i64,
}

pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
    pub refresh_token_hash: String,
    pub access_expires_at: chrono::DateTime<Utc>,
    pub refresh_expires_at: chrono::DateTime<Utc>,
}

fn bytes_to_hex(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn hash_refresh_token(token: &str) -> String {
    bytes_to_hex(Sha256::digest(token.as_bytes()))
}

pub fn generate_refresh_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes_to_hex(bytes)
}

pub fn issue_tokens(
    config: &Config,
    user_id: Uuid,
    email: &str,
    app_slug: &str,
    roles: Vec<String>,
) -> AppResult<TokenPair> {
    let now = Utc::now();
    let access_expires_at = now + Duration::minutes(config.access_token_ttl_minutes);
    let refresh_expires_at = now + Duration::days(config.refresh_token_ttl_days);

    let claims = AccessTokenClaims {
        sub: user_id.to_string(),
        email: email.to_string(),
        iss: config.auth_issuer.clone(),
        aud: app_slug.to_string(),
        roles,
        exp: access_expires_at.timestamp(),
        iat: now.timestamp(),
    };

    let access_token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(config.jwt_secret.as_bytes()),
    )
    .map_err(|e| AppError::Internal(format!("failed to encode jwt: {e}")))?;

    let refresh_token = generate_refresh_token();
    let refresh_token_hash = hash_refresh_token(&refresh_token);

    Ok(TokenPair {
        access_token,
        refresh_token,
        refresh_token_hash,
        access_expires_at,
        refresh_expires_at,
    })
}

pub fn decode_access_token(config: &Config, token: &str, expected_aud: Option<&str>) -> AppResult<AccessTokenClaims> {
    let mut validation = Validation::default();
    validation.set_issuer(&[config.auth_issuer.as_str()]);
    validation.validate_exp = true;

    let token_data = decode::<AccessTokenClaims>(
        token,
        &DecodingKey::from_secret(config.jwt_secret.as_bytes()),
        &validation,
    )?;

    if token_data.claims.exp < Utc::now().timestamp() {
        return Err(AppError::Unauthorized);
    }

    if token_data.claims.iss != config.auth_issuer {
        return Err(AppError::Unauthorized);
    }

    if let Some(aud) = expected_aud {
        if token_data.claims.aud != aud {
            return Err(AppError::Forbidden);
        }
    }

    Ok(token_data.claims)
}
