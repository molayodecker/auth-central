use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::AppResult;
use crate::services::session::RequestContext;

#[derive(Debug, Clone, Copy)]
pub enum AuditAction {
    Register,
    Login,
    LoginFailed,
    Logout,
    Refresh,
    RefreshFailed,
}

impl AuditAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Login => "login",
            Self::LoginFailed => "login_failed",
            Self::Logout => "logout",
            Self::Refresh => "refresh",
            Self::RefreshFailed => "refresh_failed",
        }
    }
}

pub async fn log_event(
    pool: &PgPool,
    action: AuditAction,
    user_id: Option<Uuid>,
    app_slug: Option<&str>,
    ctx: &RequestContext,
    metadata: Value,
) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO audit_logs (user_id, action, app_slug, ip_address, user_agent, metadata)
        VALUES ($1, $2, $3, $4::inet, $5, $6)
        "#,
    )
    .bind(user_id)
    .bind(action.as_str())
    .bind(app_slug)
    .bind(ctx.ip_address.as_deref())
    .bind(&ctx.user_agent)
    .bind(metadata)
    .execute(pool)
    .await?;

    Ok(())
}
