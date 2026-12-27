# Project Guidance

## Commands

| Command | Purpose |
|---------|---------|
| `go test ./...` | Run the root `github.com/go-pkgz/auth` module tests. |
| `cd v2 && go test ./...` | Run the `github.com/go-pkgz/auth/v2` module tests. |
| `go test -timeout=60s -v -race -p 1 -covermode=atomic -coverprofile=$GITHUB_WORKSPACE/profile.cov ./...` | Root-module CI test command from `.github/workflows/ci.yml`. |
| `cd v2 && go test -timeout=60s -v -race -p 1 -covermode=atomic -coverprofile=$GITHUB_WORKSPACE/profile.cov ./...` | v2-module CI test command from `.github/workflows/ci-v2.yml`. |
| `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run --max-issues-per-linter=0 --max-same-issues=0` | Reproduce root-module CI lint locally. |
| `cd v2 && go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run --config ../.golangci.yml --max-issues-per-linter=0 --max-same-issues=0` | Reproduce v2-module CI lint locally. |
| `~/.claude/format.sh` | Format Go code when available; it runs gofmt/goimports. |
| `gofmt -w <files>` and `goimports -w <files>` | Format Go code. |

## Architecture

- root module `github.com/go-pkgz/auth` is the v1 API; `v2/` is a separate Go module `github.com/go-pkgz/auth/v2` with mirrored packages.
- `_example/` is a separate example module that replaces `github.com/go-pkgz/auth/v2 => ../v2`; v2 CI builds it before testing `v2/`.
- `auth.go` wires the public `Service`, providers, middleware, token service, avatar proxy, and security headers.
- `provider/` contains OAuth1/OAuth2, Apple, direct, verify, Telegram, dev, and custom-provider flows; the steps the OAuth1, OAuth2 and Apple logins share are in `login.go`, the client of the Telegram API is in `telegram_api.go`; most provider changes need the same change under `v2/provider/`.
- `token/` wraps JWT/cookie/XSRF behavior; v1 uses `github.com/golang-jwt/jwt` v3 claims, v2 uses `github.com/golang-jwt/jwt/v5` registered claims.
- `avatar/` owns avatar proxying/storage and has filesystem, bbolt, GridFS, and no-op stores.
- `middleware/` owns auth, trace, admin-only, RBAC, basic auth, validator, token refresh, and request user context.

## CI and Lint Notes

- CI pins golangci-lint through GitHub Actions (`golangci/golangci-lint-action@v9` with `version: v2.16.0` in `.github/workflows/ci*.yml`). Newer local `golangci-lint` versions can report extra `gosec` findings that CI does not enforce.
- Root CI (`.github/workflows/ci.yml`) ignores `v2/**`, `_example/**`, and `ci-v2.yml`; v2 CI (`.github/workflows/ci-v2.yml`) runs only for `v2/**`, `_example/**`, and `ci-v2.yml` changes.
- Mongo-backed tests run in CI with `ENABLE_MONGO_TESTS=true` after `wbari/start-mongoDB@v0.2` starts MongoDB 6.0.
- The workflow coverage step currently installs `github.com/mattn/goveralls@latest` with `COVERALLS_TOKEN=${{ secrets.GITHUB_TOKEN }}`; security reviews should keep checking this supply-chain path.

## Project Rules

- For behavior shared by v1 and v2, update root and `v2/` implementations and tests together unless the difference is explicitly version-specific.
- Preserve backward compatibility for public auth flows and documented query parameters. For example, direct login still supports `passwd` in the URL, so sensitive-query fixes must redact rather than remove that input path.
- Avoid logging raw user profiles, mapped `token.User` values, JWTs, OAuth tokens, confirmation tokens, or credential-bearing URLs. Use redacted request copies when passing URLs with secrets to `rest.SendErrorJSON`.
- OAuth callback handlers accept only a handshake that names their own provider: read it with `loadHandshake` before the token exchange, in root and `v2/`. The state alone does not tell which provider started the login.
- Only a user token from a cookie is refreshed, and only within `CookieDuration` after it expired. `token.Service.Get` enforces the age limit, and the middleware checks the token's source again, because a token can expire while the `Validator` runs. Keep both checks, in root and `v2/`.
- `AllowedRedirectHosts` hardening is opt-in. Nil keeps legacy permissive `from` redirects; a non-nil getter enables host validation.
- Verify-provider confirmation tokens are one-shot within one `Service` by default: nil `VerifConfirmationStore` makes `AddVerifProvider` install an in-memory store for that service, and its redeemed tokens are forgotten on restart. They are one-shot across services and instances only with a shared `VerifConfirmationStore`.
- Avatar handling is security-sensitive: keep content-type validation, image dimension/size caps, and bot-token URL redaction intact in both root and v2.

## Testing Gotchas

- Run `go test ./...` in both the root and `v2/`. The two runs can overlap with `ENABLE_MONGO_TESTS` unset.
- When reproducing CI lint, use the pinned `v2.16.0` command above, not the globally installed `golangci-lint` binary unless its version matches CI.
- Test servers in both modules use ports assigned by the kernel. In `auth_test.go`, use `prepService` for the service URL and `prepDevService` for tests that log in through the dev provider. In `provider/`, use `serveLocal`, or `listenLocal` with `startServer` when two servers need each other's URL.
- `go test ./...` in the root includes Mongo tests only when `ENABLE_MONGO_TESTS` is set, and any value counts, `false` too; without it, CI-only Mongo coverage may not run locally.
- The MongoDB avatar tests of root and v2 drop and refill the same `test.ava_fs` collections. With `ENABLE_MONGO_TESTS` set, run the two avatar suites one after the other.
- On macOS, loopback connections to an `httptest.NewServer` can reset before the server accepts them during a burst of about 100 concurrent requests. For handler concurrency tests, call `mux.ServeHTTP` with a separate `httptest.NewRecorder` per request. See `TestAuthJWTRefreshConcurrentWithCache`.
- `TestStore_NewStoreMongoPingFailureDisconnects` (root and v2 `avatar/`) compares `runtime.NumGoroutine` with a baseline. Every avatar test that opens a mongo store must close it, or leaked clients' heartbeat goroutines skew the count when `ENABLE_MONGO_TESTS=true`. Poll such counts in a plain loop: testify's `Eventually` runs its condition in an extra goroutine.

## Release

- When both modules are released, tag and release v1 (`v1.x.y`) first and v2 (`v2.x.y`) after it, so that GitHub marks the v2 release as the latest.
