---
worth: later
where: provider/login.go:startSession
added: 2026-12-25
---
# login answer shows the user from before ClaimsUpd

`TokenService.Set` returns the claims the token was signed with, after `ClaimsUpd`. `startSession` and the
login handlers of direct, verify and Telegram ignore them and answer with the user they passed in. When
`ClaimsUpd` returns a changed copy of the user, for example with the app's own id, the JSON answer shows
the provider's user while the session and `/auth/user` have the changed one. An updater that edits the user
in place is not affected. Same in `v2/provider/`.

It shows only when the login ends with a JSON answer: no `from` address, or a refused one. Fix: answer with
the user of the claims `Set` returned, in both modules. This changes the login answer for apps with such an
updater, so it needs a release note. The user passed to the OAuth2 `BearerTokenHook` is a separate question.
Surfaced reviewing PR #369, which moved this code unchanged; deferred because nobody has reported it.
