# Auth Service

Authentication & Authorization microservice for the Apized platform.

## Stack

- **Java 21** + **Micronaut** framework
- **PostgreSQL** (via Flyway migrations)
- **RabbitMQ** for async events
- **JWT** (auth0 java-jwt) for token management
- **Gradle** multi-project build (`:server`, `:client`)
- **GraalVM** native image support
- Tests in **Groovy + Cucumber (BDD)** with TestContainers

## Project Structure

```
server/   - Main auth server (Micronaut app)
client/   - Java client library for other Apized services
```

## Build & Test

```bash
./gradlew clean build          # Build everything
./gradlew clean test           # Run integration tests
./gradlew :server:run          # Run server locally
./gradlew :client:publish      # Publish client JAR
```

## Key Env Vars

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `80` | Server port |
| `DB_HOST/PORT/NAME/USER/PASS` | — | PostgreSQL connection |
| `AUTH_TOKEN_SECRET` | `boatymcboatface` | JWT signing secret |
| `AUTH_TOKEN_DURATION` | `3600` | Token TTL (seconds) |
| `RABBITMQ_URI/USERNAME/PASSWORD` | — | RabbitMQ connection |
| `OTEL_ENABLED/OTEL_ENDPOINT` | — | OpenTelemetry tracing |
| `AUTH_OAUTH_STATE_TTL_SECONDS` | `600` | How long a started OAuth flow stays valid |

## Domain Model

- **User** — accounts with email verification, BCrypt password hashing
- **Role** — RBAC roles with permissions, assigned to users
- **Token** — JWT generation, validation, renewal, login/logout
- **OAuth** — provider configurations for social login

## OAuth login contract

OAuth is a two-step, browser-bound flow. Clients must not build the provider URL themselves.

| Step | Request | Behaviour |
|---|---|---|
| Start | `GET /tokens/oauth/{slug}/authorize` | Mints a random `state`, stores it in the host-only `oauth_state` cookie, and `302`s to the provider with `state` and the server-derived `redirect_uri` |
| Complete | `GET`/`POST /tokens/oauth/{slug}` with `code` **and** `state` | Rejects unless `state` equals the cookie value, then exchanges the code and sets the session cookie |

- The `state` value is `{slug}.{random}` — a state minted for one provider cannot complete another provider's callback.
- The `oauth_state` cookie is deliberately **host-only** (no `Domain`), scoped to `Path=/tokens/oauth`, HttpOnly, `Secure` + `SameSite=None` when `auth.cookie.secure` is set, and expired on every callback. A parent-domain cookie can be written by any sibling subdomain, which would restore the login-CSRF this guards against; do not add a domain to it.
- A callback without a state, without the cookie, or with a mismatched state returns `401` with an HTML body and **never** performs the code exchange.
- `auth.oauth.state.ttl-seconds` (`AUTH_OAUTH_STATE_TTL_SECONDS`, default `600`) bounds how long a started flow stays valid. Unset or non-positive values fall back to the default.
- `Oauth.loginUrl` is still returned by `GET /oauths` for display/discovery, but it is not a usable entry point any more: appending `redirect_uri` to it and navigating skips state minting, so the callback is rejected.

## Source Layout

```
server/src/main/java/org/apized/auth/
  api/user/    - User CRUD, password reset, verification
  api/role/    - Role & permission management
  api/token/   - Login, token generation/renewal
  api/oauth/   - OAuth provider integration
  oauth/       - OAuth client implementations
  security/    - Auth/encryption utilities
```

## Database Migrations

Flyway migrations live in `server/src/main/resources/db/migration/`.

## Testing Conventions

- Integration tests: `server/src/test/groovy/`
- BDD feature files: `server/src/test/resources/features/`
- Uses TestContainers for PostgreSQL — no mocking of the database

## Apized Framework

This project uses the Apized framework (`apizedVersion=2.0.2`). Use the `apized` skill when working with framework-specific patterns (behaviors, repository extensions, permissions, federation).

## Versions

- Project version: `gradle.properties` → `version`
- Apized version: `gradle.properties` → `apizedVersion`
- Release managed by Gradle Release Plugin
