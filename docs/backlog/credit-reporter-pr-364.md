---
worth: yes
where: provider/service.go:isHandshakeFor
added: 2026-12-20
---
# credit the reporter of PR 364 in the next release notes

James Khor (@jamesKhor) reported the problem fixed in https://github.com/go-pkgz/auth/pull/364 and asked
for credit. The next v1 and v2 release notes should credit him on that entry, and list as a behavior
change that the OAuth callbacks answer 403 to a handshake that names another provider or none. Remove
this file with the release.
