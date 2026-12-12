# Proxies

- Proxy groups list
- Saved groups while the core is off, with the app's own selector of a
  profile that declares no final route; a choice made there applies at the
  next start
- Current selection badge
- Node delay and liveness indicator. Manual latency tests allow 3000 ms per
  proxy node, including while the core is off.
- Quick switch actions
- Tray parity hooks

On Windows, the core applies a selector's configured default, including a
saved manual choice, before it opens listeners. This also applies when a
subscription update re-enables the same profile's routing cache. Groups
without an explicit default can still use a valid cached member. The app
checks each saved choice against the running group before showing it as ready.

A URL-test group measures its configured members periodically. If a connection
fails to open through the selected member, a later connection can use another
member with a successful measurement before the next probe. The failed request
is returned to its caller. Caller cancellation preserves the measurements, as
does a successful probe newer than the failed attempt. With no measured healthy
alternative, recovery still depends on the upstream and subsequent checks.
