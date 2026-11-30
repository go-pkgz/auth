---
worth: yes
where: avatar/store.go:NewStore
added: 2026-11-30
---
# NewStore errors echo the store address, password included

`NewStore` puts the whole address into its errors: `can't parse store url %s` for an unknown scheme,
and `can't parse mongo store uri %s: %w` when `parseExtMongoURI` fails, where the wrapped
`*url.Error` prints the raw input a second time. A `mongodb://user:pass@host` address therefore leaks
its password into whatever logs the error; remark42 returns it to its startup, which logs it. Today
this takes a mistyped scheme or an address `url.Parse` rejects, such as an unescaped `%` in the
password. Same in `v2/avatar`. Surfaced reviewing PR #355.

Fix: name only the scheme in the fallback error, and in the mongo branch drop the raw address and wrap
`url.Error.Err` instead of the `*url.Error`. `TestStore_NewStore` pins the echoed form and changes with
it. Must land before or with `avatar-gridfs-pulls-in-mongo-driver.md`: once the MongoDB branch is gone,
every existing MongoDB address falls into the fallback error.
