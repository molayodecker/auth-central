use axum::{extract::State, Json};
use chrono::Utc;
use serde::Serialize;

use crate::error::{AppError, AppResult};
use crate::middleware::auth::AuthUser;
use crate::models::user::UserProfile;
use crate::services::token::AccessTokenClaims;
use crate::AppState;

#[derive(Serialize)]
pub struct MeResponse {
    pub profile: UserProfile,
    pub claims: AccessTokenClaims,
}

pub async fn me(State(state): State<AppState>, auth: AuthUser) -> AppResult<Json<MeResponse>> {
    let user = sqlx::query_as::<_, (uuid::Uuid, String, String, chrono::DateTime<Utc>)>(
        r#"
        SELECT id, email, status, created_at
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(auth.user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    let roles = fetch_user_roles_for_app(&state, auth.user_id, &auth.aud).await?;

    let profile = UserProfile {
        id: user.0,
        email: user.1,
        status: user.2,
        roles,
        created_at: user.3,
    };

    if profile.status != "active" {
        return Err(AppError::AccountDisabled);
    }

    Ok(Json(MeResponse {
        profile,
        claims: auth.claims,
    }))
}

pub async fn fetch_user_roles_for_app(
    state: &AppState,
    user_id: uuid::Uuid,
    app_slug: &str,
) -> AppResult<Vec<String>> {
    let roles = sqlx::query_scalar::<_, String>(
        r#"
        SELECT r.slug
        FROM user_roles ur
        INNER JOIN roles r ON r.id = ur.role_id
        INNER JOIN apps a ON a.id = r.app_id
        WHERE ur.user_id = $1 AND a.slug = $2
        ORDER BY r.slug
        "#,
    )
    .bind(user_id)
    .bind(app_slug)
    .fetch_all(&state.pool)
    .await?;

    Ok(roles)
}
