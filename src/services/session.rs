use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::session::Session;
use crate::services::token::TokenPair;

pub struct RequestContext {
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
}

pub async fn create_session(
    pool: &PgPool,
    user_id: Uuid,
    tokens: &TokenPair,
    ctx: &RequestContext,
) -> AppResult<Session> {
    let session = sqlx::query_as::<_, Session>(
        r#"
        INSERT INTO sessions (user_id, refresh_token_hash, user_agent, ip_address, expires_at)
        VALUES ($1, $2, $3, $4::inet, $5)
        RETURNING id, user_id, refresh_token_hash, user_agent::text, host(ip_address)::text, expires_at, revoked_at, created_at
        "#,
    )
    .bind(user_id)
    .bind(&tokens.refresh_token_hash)
    .bind(&ctx.user_agent)
    .bind(ctx.ip_address.as_deref())
    .bind(tokens.refresh_expires_at)
    .fetch_one(pool)
    .await?;

    Ok(session)
}

pub async fn find_active_session_by_refresh_hash(
    pool: &PgPool,
    refresh_token_hash: &str,
) -> AppResult<Session> {
    let session = sqlx::query_as::<_, Session>(
        r#"
        SELECT id, user_id, refresh_token_hash, user_agent::text, host(ip_address)::text, expires_at, revoked_at, created_at
        FROM sessions
        WHERE refresh_token_hash = $1
          AND revoked_at IS NULL
          AND expires_at > NOW()
        "#,
    )
    .bind(refresh_token_hash)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    Ok(session)
}

pub async fn revoke_session(pool: &PgPool, session_id: Uuid) -> AppResult<()> {
    let result = sqlx::query(
        r#"
        UPDATE sessions
        SET revoked_at = NOW()
        WHERE id = $1 AND revoked_at IS NULL
        "#,
    )
    .bind(session_id)
    .execute(pool)
    .await?;

    if result.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

pub async fn revoke_session_by_refresh_hash(
    pool: &PgPool,
    refresh_token_hash: &str,
) -> AppResult<Uuid> {
    let row = sqlx::query_scalar::<_, Uuid>(
        r#"
        UPDATE sessions
        SET revoked_at = NOW()
        WHERE refresh_token_hash = $1 AND revoked_at IS NULL
        RETURNING id
        "#,
    )
    .bind(refresh_token_hash)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    Ok(row)
}

pub async fn rotate_session(
    pool: &PgPool,
    old_session_id: Uuid,
    user_id: Uuid,
    tokens: &TokenPair,
    ctx: &RequestContext,
) -> AppResult<Session> {
    let mut tx = pool.begin().await?;

    let revoked = sqlx::query(
        r#"
        UPDATE sessions
        SET revoked_at = NOW()
        WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL
        "#,
    )
    .bind(old_session_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;

    if revoked.rows_affected() == 0 {
        return Err(AppError::Unauthorized);
    }

    let session = sqlx::query_as::<_, Session>(
        r#"
        INSERT INTO sessions (user_id, refresh_token_hash, user_agent, ip_address, expires_at)
        VALUES ($1, $2, $3, $4::inet, $5)
        RETURNING id, user_id, refresh_token_hash, user_agent::text, host(ip_address)::text, expires_at, revoked_at, created_at
        "#,
    )
    .bind(user_id)
    .bind(&tokens.refresh_token_hash)
    .bind(&ctx.user_agent)
    .bind(ctx.ip_address.as_deref())
    .bind(tokens.refresh_expires_at)
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(session)
}

pub async fn revoke_all_user_sessions(pool: &PgPool, user_id: Uuid) -> AppResult<()> {
    sqlx::query(
        r#"
        UPDATE sessions
        SET revoked_at = NOW()
        WHERE user_id = $1 AND revoked_at IS NULL
        "#,
    )
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(())
}
