use std::env;

use crate::error::{AppError, AppResult};

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub jwt_secret: String,
    pub auth_issuer: String,
    pub access_token_ttl_minutes: i64,
    pub refresh_token_ttl_days: i64,
    pub port: u16,
    pub app_env: AppEnv,
    pub cors_allowed_origins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppEnv {
    Development,
    Production,
}

impl Config {
    pub fn from_env() -> AppResult<Self> {
        dotenvy::dotenv().ok();

        let database_url = env::var("DATABASE_URL")
            .map_err(|_| AppError::Internal("DATABASE_URL is required".into()))?;

        let jwt_secret = env::var("JWT_SECRET")
            .map_err(|_| AppError::Internal("JWT_SECRET is required".into()))?;
        if jwt_secret.len() < 64 {
            return Err(AppError::Internal(
                "JWT_SECRET must be at least 64 characters".into(),
            ));
        }

        let auth_issuer = env::var("AUTH_ISSUER")
            .unwrap_or_else(|_| "https://auth.tryinstaclean.com".to_string());

        let access_token_ttl_minutes = env::var("ACCESS_TOKEN_TTL_MINUTES")
            .unwrap_or_else(|_| "15".to_string())
            .parse()
            .map_err(|_| AppError::Internal("ACCESS_TOKEN_TTL_MINUTES must be a number".into()))?;

        let refresh_token_ttl_days = env::var("REFRESH_TOKEN_TTL_DAYS")
            .unwrap_or_else(|_| "30".to_string())
            .parse()
            .map_err(|_| AppError::Internal("REFRESH_TOKEN_TTL_DAYS must be a number".into()))?;

        let port = env::var("PORT")
            .unwrap_or_else(|_| "8080".to_string())
            .parse()
            .map_err(|_| AppError::Internal("PORT must be a valid u16".into()))?;

        let app_env = match env::var("APP_ENV")
            .unwrap_or_else(|_| "development".to_string())
            .to_lowercase()
            .as_str()
        {
            "production" | "prod" => AppEnv::Production,
            _ => AppEnv::Development,
        };

        let cors_allowed_origins = if let Ok(origins) = env::var("CORS_ALLOWED_ORIGINS") {
            origins
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            match app_env {
                AppEnv::Production => vec![
                    "https://auth.tryinstaclean.com".to_string(),
                    "https://admin.tryinstaclean.com".to_string(),
                    "https://instahomes.vercel.app".to_string(),
                ],
                AppEnv::Development => vec![
                    "http://localhost:3000".to_string(),
                    "http://localhost:5173".to_string(),
                    "http://localhost:8080".to_string(),
                    "http://127.0.0.1:3000".to_string(),
                    "http://127.0.0.1:5173".to_string(),
                    "http://127.0.0.1:8080".to_string(),
                ],
            }
        };

        Ok(Self {
            database_url,
            jwt_secret,
            auth_issuer,
            access_token_ttl_minutes,
            refresh_token_ttl_days,
            port,
            app_env,
            cors_allowed_origins,
        })
    }
}
