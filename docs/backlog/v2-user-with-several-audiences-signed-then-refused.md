---
worth: later
where: v2/token/jwt.go:Set
added: 2026-12-26
---
# In v2 a user with several audiences gets a cookie the next request refuses

`Set` in v2 can sign a user token with several audiences and writes its cookies, while `Get` refuses a token with a
user unless it has exactly one, with "aud is not of size 1". So a `ClaimsUpdater` that gives a user two audiences
leaves him signed out. For example, a direct login can return 200 and replace a working cookie, then `Auth` rejects
the next request using that cookie with 401 by default. The mismatch was reproduced on 8e11195. It came with the move
to jwt v5, where `aud` became a list. In v1 `aud` is a single string, so it is not affected.

Nobody gains access. An application that does this for every user sees it on the first login, one that does it for
some users or only on refresh can miss it. Surfaced reviewing PR #405.

Fix: in `Set`, refuse claims with a user and more than one audience, after `ClaimsUpd` has run and before any header
is written. Leave `Token` and `Parse` as they are: `TestJWT_AudienceEncoding` covers a user with two audiences there.
