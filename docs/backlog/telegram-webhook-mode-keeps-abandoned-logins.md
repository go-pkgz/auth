---
worth: later
where: provider/telegram.go:ProcessUpdate
added: 2026-12-25
---
# Abandoned Telegram logins stay in memory while ProcessUpdate gets no updates

`Run` removes expired login requests on a timer. An application that calls `ProcessUpdate` instead, for
example from a webhook, gets that cleanup only after each update. When the webhook stops delivering while
the site keeps offering the login, each login that is started and never checked again stays in the map until
the next update, well past its ten minutes. A check from the site removes only its own expired token. A
login that fails in `botUsername` leaves its entry behind too, because `addToken` runs first.

Entries are small and any update clears the expired ones. Memory use depends on how many logins are
abandoned between updates. A prolonged webhook outage with steady login traffic is one example. A likely
fix is calling `removeExpired` from `addToken`, at most once per `expiredCleanupInterval`, with no new
goroutine. Same code in `v2/provider/telegram.go`. Surfaced reviewing PR #387, which did not change it.
