---
worth: later
where: token/jwt.go:token
added: 2026-12-25
---
# With AudSecrets a token for a blank aud is signed, then refused

`token` signs a claim with a blank `aud`, while `Parse` with `AudSecrets` on refuses it in `aud` with
"can't retrieve audience from the token". So a login that names no site issues a token the same service
never accepts. Same code in `v2/token/jwt.go`. It takes `AudSecrets: true`, no `AudienceReader`, and a
`SecretReader` that returns a non-empty secret for a blank aud. Reproduced in v2:

- verify provider, `/login?user=u&address=a@example.com` without `site`: status 200 and the message is
  sent, then its link answers 403 "failed to verify confirmation token"
- direct provider, login without `aud`: status 200 and a cookie, then the next request fails. The new
  cookie also replaces a working one.

Nobody gains access. A client that never names the site can't log in at all, so its author sees it on the
first try. Surfaced reviewing PR #376.

Fix: with `AudSecrets` on, refuse an `aud` that is blank after `strings.TrimSpace` in `token`, after
`ClaimsUpd` has run and before signing, as `aud` does on the way back. The login then fails with an error
and no message goes out. Services without `AudSecrets` keep working with a blank `aud`.
