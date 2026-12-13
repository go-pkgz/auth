---
worth: later
where: middleware/auth.go:resetCookies
added: 2026-12-13
---
# resetCookies multi-cookie guard skips a TokenService that embeds token.Service

`resetCookies` keeps the cookies when the rejected token came from a later one of several JWT cookies, so a
cookie another site set on the parent domain cannot sign the user out of this service. The guard runs only
when `Authenticator.JWTService` is the concrete `*token.Service`, and it repeats `Get`'s query, header, cookie
order from that type's fields. A custom `TokenService` that embeds `token.Service` inherits the multi-cookie
selection through the promoted `Get` but fails the type assertion, so it still expires this service's own
session when the XSRF header selects a later cookie that the middleware then rejects.

Nobody is known to hit it: both `auth.Service` constructors install the concrete type, and the only embedder
in the repo is `bodyJwtService` in `middleware/auth_test.go`. Same in v2.

The obvious fix, comparing `tkn` with the first cookie of its name and dropping the type assertion, changes
the tested behavior for a query or header token that matches a later cookie (those requests reset today). Two
shapes keep it: an optional interface on `token.Service` that reports whether `Get` read the token from a
later JWT cookie, which an embedder inherits, or a godoc line on `Authenticator.JWTService` saying the guard
needs the concrete type.

Surfaced reviewing https://github.com/go-pkgz/auth/pull/360.
