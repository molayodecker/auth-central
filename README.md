# auth-central

Central authentication platform for multiple products. Instaclean mobile, admin, cleaner portal, and Instahomes are first-party **registered clients** in the `apps` table; add new SaaS products by seeding additional app rows and roles.

## Stack

- Rust 2021, Axum, SQLx 0.9 (PostgreSQL)
- Argon2id password hashing
- Short-lived JWT access tokens
- Opaque refresh tokens (SHA-256 hashed in the database)

## Prerequisites

- Rust 1.94+
- PostgreSQL 16+ (or Docker Compose)

## Setup

1. Copy environment file:

```bash
cp .env.example .env
```

2. Edit `.env` — set `DATABASE_URL` and a `JWT_SECRET` of at least 64 characters.

3. Start PostgreSQL (Docker):

```bash
docker compose up -d postgres
```

4. Run migrations (automatic on app startup, or manually):

```bash
cargo install sqlx-cli --no-default-features --features postgres
export DATABASE_URL=postgres://postgres:postgres@localhost:5432/auth_central
sqlx database create 2>/dev/null || true
sqlx migrate run
```

5. Run the server:

```bash
cargo run
```

Server listens on `PORT` (default `8080`).

## Docker (app + database)

```bash
docker compose up --build
```

## API examples

### Health

```bash
curl -s http://localhost:8080/health
```

### Register (Instaclean — default role: customer)

```bash
curl -s -X POST http://localhost:8080/auth/register \
  -H 'Content-Type: application/json' \
  -d '{
    "email": "user@example.com",
    "password": "SecurePass123!",
    "app_slug": "instaclean"
  }'
```

### Login

```bash
curl -s -X POST http://localhost:8080/auth/login \
  -H 'Content-Type: application/json' \
  -d '{
    "email": "user@example.com",
    "password": "SecurePass123!",
    "app_slug": "instaclean"
  }'
```

### Refresh

```bash
curl -s -X POST http://localhost:8080/auth/refresh \
  -H 'Content-Type: application/json' \
  -d '{
    "refresh_token": "<refresh_token_from_login>",
    "app_slug": "instaclean"
  }'
```

### Me (JWT)

```bash
curl -s http://localhost:8080/me \
  -H "Authorization: Bearer <access_token>"
```

### Logout

```bash
curl -s -X POST http://localhost:8080/auth/logout \
  -H 'Content-Type: application/json' \
  -d '{
    "refresh_token": "<refresh_token>"
  }'
```

## Apps and default registration roles

| App slug           | Default role on register |
|--------------------|--------------------------|
| instaclean         | customer                 |
| instahomes         | buyer                    |

Other apps (`instaclean-admin`, `cleaner-portal`) require roles assigned by an administrator.

## Security notes

- Passwords are hashed with Argon2id; never stored in plain text.
- Refresh tokens are opaque random values; only SHA-256 hashes are stored.
- JWT claims are limited to `sub`, `email`, `iss`, `aud`, `roles`, `exp`, `iat`.
- Access tokens are short-lived (default 15 minutes).
- Refresh rotation revokes the previous session in a transaction before issuing a new one.
- Audit events: `register`, `login`, `login_failed`, `logout`, `refresh`, `refresh_failed`.
- CORS: production (`APP_ENV=production`) allows only `https://auth.tryinstaclean.com`, `https://admin.tryinstaclean.com`, and `https://instahomes.vercel.app` unless `CORS_ALLOWED_ORIGINS` is set. Development allows localhost origins.

## Configuration (12-factor)

All configuration via environment variables — see `.env.example`. Logs go to stdout. The process binds to `PORT` and is stateless (session state in PostgreSQL).

## Future: OIDC

Structured for future OpenID Connect (external IdPs, authorization code flow, JWKS). Full OIDC/OAuth social login is **not** implemented yet.
# auth-central
