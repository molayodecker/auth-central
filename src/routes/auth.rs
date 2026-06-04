use axum::{
    extract::State,
    http::HeaderMap,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use validator::Validate;

use crate::error::{AppError, AppResult};
use crate::routes::users::fetch_user_roles_for_app;
use crate::services::audit::{log_event, AuditAction};
use crate::services::password::{hash_password, verify_password};
use crate::services::session::{
    create_session, find_active_session_by_refresh_hash, revoke_session, rotate_session,
    RequestContext,
};
use crate::services::token::{hash_refresh_token, issue_tokens};
use crate::AppState;

#[derive(Debug, Deserialize, Validate)]
pub struct RegisterRequest {
    #[validate(email(message = "Invalid email address"))]
    pub email: String,
    #[validate(length(min = 12, message = "Password must be at least 12 characters"))]
    pub password: String,
    #[validate(length(min = 1, message = "app_slug is required"))]
    pub app_slug: String,
}

#[derive(Debug, Deserialize, Validate)]
pub struct LoginRequest {
    #[validate(email(message = "Invalid email address"))]
    pub email: String,
    pub password: String,
    #[validate(length(min = 1, message = "app_slug is required"))]
    pub app_slug: String,
}

#[derive(Debug, Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
    #[serde(default)]
    pub app_slug: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LogoutRequest {
    pub refresh_token: String,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub user_id: Uuid,
    pub email: String,
    pub roles: Vec<String>,
}

fn request_context(headers: &HeaderMap) -> RequestContext {
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let ip_address = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_string())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        });

    RequestContext {
        user_agent,
        ip_address,
    }
}

fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

fn map_unique_email_violation(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(db) = &err {
        if db.code().as_deref() == Some("23505") {
            return AppError::Conflict("Email is already registered".into());
        }
    }
    AppError::from(err)
}

async fn ensure_app_exists(state: &AppState, app_slug: &str) -> AppResult<Uuid> {
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM apps WHERE slug = $1")
        .bind(app_slug)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::BadRequest(format!("Unknown app: {app_slug}")))
}

fn default_role_slug(app_slug: &str) -> Option<&'static str> {
    match app_slug {
        "instaclean" => Some("customer"),
        "instahomes" => Some("buyer"),
        _ => None,
    }
}

async fn assign_default_role(
    state: &AppState,
    user_id: Uuid,
    app_slug: &str,
) -> AppResult<Vec<String>> {
    let role_slug = default_role_slug(app_slug).ok_or_else(|| {
        AppError::BadRequest(format!(
            "No default role for app '{app_slug}'; contact an administrator"
        ))
    })?;

    let role_id = sqlx::query_scalar::<_, Uuid>(
        r#"
        SELECT r.id
        FROM roles r
        INNER JOIN apps a ON a.id = r.app_id
        WHERE a.slug = $1 AND r.slug = $2
        "#,
    )
    .bind(app_slug)
    .bind(role_slug)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::Internal("default role not found in database".into()))?;

    sqlx::query(
        r#"
        INSERT INTO user_roles (user_id, role_id)
        VALUES ($1, $2)
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(user_id)
    .bind(role_id)
    .execute(&state.pool)
    .await?;

    fetch_user_roles_for_app(state, user_id, app_slug).await
}

pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RegisterRequest>,
) -> AppResult<Json<TokenResponse>> {
    body.validate()
        .map_err(|e| AppError::BadRequest(e.to_string()))?;

    let ctx = request_context(&headers);
    let email = normalize_email(&body.email);
    let app_slug = body.app_slug.trim().to_string();

    ensure_app_exists(&state, &app_slug).await?;

    let existing = sqlx::query_scalar::<_, i64>(
        r#"SELECT 1 FROM users WHERE LOWER(email) = $1"#,
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;

    if existing.is_some() {
        return Err(AppError::Conflict("Email is already registered".into()));
    }

    let password_hash = hash_password(&body.password)?;
    let user_id = sqlx::query_scalar::<_, Uuid>(
        r#"
        INSERT INTO users (email, password_hash)
        VALUES ($1, $2)
        RETURNING id
        "#,
    )
    .bind(&email)
    .bind(&password_hash)
    .fetch_one(&state.pool)
    .await
    .map_err(map_unique_email_violation)?;

    let roles = assign_default_role(&state, user_id, &app_slug).await?;

    let tokens = issue_tokens(&state.config, user_id, &email, &app_slug, roles.clone())?;
    create_session(&state.pool, user_id, &tokens, &ctx).await?;

    log_event(
        &state.pool,
        AuditAction::Register,
        Some(user_id),
        Some(&app_slug),
        &ctx,
        json!({}),
    )
    .await?;

    Ok(Json(token_response(user_id, &email, roles, tokens)))
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginRequest>,
) -> AppResult<Json<TokenResponse>> {
    body.validate()
        .map_err(|e| AppError::BadRequest(e.to_string()))?;

    let ctx = request_context(&headers);
    let email = normalize_email(&body.email);
    let app_slug = body.app_slug.trim().to_string();

    ensure_app_exists(&state, &app_slug).await?;

    let user = sqlx::query_as::<_, (Uuid, String, String)>(
        r#"
        SELECT id, password_hash, status
        FROM users
        WHERE LOWER(email) = $1
        "#,
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;

    let Some((user_id, password_hash, status)) = user else {
        log_event(
            &state.pool,
            AuditAction::LoginFailed,
            None,
            Some(&app_slug),
            &ctx,
            json!({ "reason": "unknown_email" }),
        )
        .await?;
        return Err(AppError::InvalidCredentials);
    };

    if status != "active" {
        log_event(
            &state.pool,
            AuditAction::LoginFailed,
            Some(user_id),
            Some(&app_slug),
            &ctx,
            json!({ "reason": "account_disabled" }),
        )
        .await?;
        return Err(AppError::AccountDisabled);
    }

    if !verify_password(&body.password, &password_hash)? {
        log_event(
            &state.pool,
            AuditAction::LoginFailed,
            Some(user_id),
            Some(&app_slug),
            &ctx,
            json!({ "reason": "invalid_password" }),
        )
        .await?;
        return Err(AppError::InvalidCredentials);
    }

    let roles = fetch_user_roles_for_app(&state, user_id, &app_slug).await?;
    if roles.is_empty() {
        return Err(AppError::Forbidden);
    }

    let tokens = issue_tokens(&state.config, user_id, &email, &app_slug, roles.clone())?;
    create_session(&state.pool, user_id, &tokens, &ctx).await?;

    log_event(
        &state.pool,
        AuditAction::Login,
        Some(user_id),
        Some(&app_slug),
        &ctx,
        json!({}),
    )
    .await?;

    Ok(Json(token_response(user_id, &email, roles, tokens)))
}

pub async fn refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RefreshRequest>,
) -> AppResult<Json<TokenResponse>> {
    let ctx = request_context(&headers);

    if body.refresh_token.trim().is_empty() {
        return Err(AppError::BadRequest("refresh_token is required".into()));
    }

    let refresh_hash = hash_refresh_token(body.refresh_token.trim());
    let session = match find_active_session_by_refresh_hash(&state.pool, &refresh_hash).await {
        Ok(s) => s,
        Err(e) => {
            log_event(
                &state.pool,
                AuditAction::RefreshFailed,
                None,
                body.app_slug.as_deref(),
                &ctx,
                json!({ "reason": "invalid_session" }),
            )
            .await
            .ok();
            return Err(e);
        }
    };

    let user = sqlx::query_as::<_, (Uuid, String, String)>(
        r#"SELECT id, email, status FROM users WHERE id = $1"#,
    )
    .bind(session.user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    let (user_id, email, status) = user;
    if status != "active" {
        return Err(AppError::AccountDisabled);
    }

    let app_slug = if let Some(slug) = body.app_slug.as_ref() {
        slug.trim().to_string()
    } else {
        sqlx::query_scalar::<_, String>(
            r#"
            SELECT a.slug
            FROM user_roles ur
            INNER JOIN roles r ON r.id = ur.role_id
            INNER JOIN apps a ON a.id = r.app_id
            WHERE ur.user_id = $1
            ORDER BY a.slug
            LIMIT 1
            "#,
        )
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::BadRequest("app_slug is required".into()))?
    };

    ensure_app_exists(&state, &app_slug).await?;
    let roles = fetch_user_roles_for_app(&state, user_id, &app_slug).await?;
    if roles.is_empty() {
        return Err(AppError::Forbidden);
    }

    let tokens = issue_tokens(&state.config, user_id, &email, &app_slug, roles.clone())?;
    rotate_session(
        &state.pool,
        session.id,
        user_id,
        &tokens,
        &ctx,
    )
    .await?;

    log_event(
        &state.pool,
        AuditAction::Refresh,
        Some(user_id),
        Some(&app_slug),
        &ctx,
        json!({}),
    )
    .await?;

    Ok(Json(token_response(user_id, &email, roles, tokens)))
}

pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LogoutRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let ctx = request_context(&headers);

    if body.refresh_token.trim().is_empty() {
        return Err(AppError::BadRequest("refresh_token is required".into()));
    }

    let refresh_hash = hash_refresh_token(body.refresh_token.trim());
    let session = find_active_session_by_refresh_hash(&state.pool, &refresh_hash).await?;
    let session_id = session.id;
    let user_id = session.user_id;
    revoke_session(&state.pool, session_id).await?;

    log_event(
        &state.pool,
        AuditAction::Logout,
        Some(user_id),
        None,
        &ctx,
        json!({ "session_id": session_id }),
    )
    .await?;

    Ok(Json(json!({ "message": "logged out" })))
}

fn token_response(
    user_id: Uuid,
    email: &str,
    roles: Vec<String>,
    tokens: crate::services::token::TokenPair,
) -> TokenResponse {
    let expires_in = (tokens.access_expires_at - chrono::Utc::now()).num_seconds().max(0);
    TokenResponse {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        token_type: "Bearer",
        expires_in,
        user_id,
        email: email.to_string(),
        roles,
    }
}
