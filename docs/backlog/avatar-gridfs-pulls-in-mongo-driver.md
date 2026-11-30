---
worth: later
where: avatar/gridfs.go, avatar/store.go:NewStore
added: 2026-11-30
---
# the GridFS avatar store makes every user of avatar carry the MongoDB driver

`GridFS` lives in the `avatar` package beside the local file-system, Bolt and no-op stores, and
`NewStore` builds it for a `mongodb://` or `mongodb+srv://` address. Both modules therefore require
`go.mongodb.org/mongo-driver`, and a program that imports `avatar` builds and vendors the driver and
its dependencies even when it uses another store. In remark42 they take 4.9 MB of a 33 MB vendor
directory. Same in `v2/avatar`. Fix: move `GridFS` and the MongoDB address schemes into a subpackage
such as `avatar/gridfs` that `NewStore` does not import, so only its users pay for the driver.

**For the next major release, not for v2.x: this breaks compatibility.** It removes
`avatar.NewGridFS` and the MongoDB branch of `avatar.NewStore` from the package, so a caller of
`NewGridFS` stops compiling and `NewStore` with a MongoDB address fails with "can't parse store url".
A build tag would not help either: the MongoDB requirement would stay in go.mod and the vendor
directory. Fix `newstore-error-echoes-store-uri.md` first, or every MongoDB address with a password
lands in that fallback error.
