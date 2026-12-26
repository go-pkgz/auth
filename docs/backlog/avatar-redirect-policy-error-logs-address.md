---
worth: later
where: avatar/avatar.go:load
added: 2026-12-25
---
# an error of the client's own redirect policy puts the picture address in the avatar log

`withoutURL` drops the address that `net/http` adds to a failed avatar request, but keeps the text of the cause up
to the first double quote. When the client has its own `CheckRedirect` and that callback returns an error with the
address and no quotes, such as `fmt.Errorf("blocked external redirect to %s", req.URL)`, the debug line of `Put`
has the full address, a signed one included. Same in v2.

Two ways lead there: a caller passes such a client to `Proxy.Put`, or a service sets one through
`oauth2.HTTPClient` and `avatarClient` in `provider/oauth2.go` copies its `CheckRedirect`. The clients the library
makes itself have no such callback, and nobody is known to hit it.

The smallest fix is in the retry closure of `load`: `client.Do` returns a response together with an error only when
a redirect was refused, so `e != nil && resp != nil && client.CheckRedirect != nil` can return a fixed error. The last
condition keeps "stopped after 10 redirects" for a default client. The reason a custom policy gives is then lost from
the log.

Surfaced reviewing https://github.com/go-pkgz/auth/pull/394.
