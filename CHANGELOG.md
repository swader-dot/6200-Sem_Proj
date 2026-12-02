# Changelog

## 1.1.0
- Fixed: a malformed request URL (for example `GET //`) crashed the server. It now returns 400, and a top-level handler catches unexpected errors.
- Fixed: JSON sign-in requests with `Content-Type: application/json; charset=utf-8` were rejected.
- Fixed: the sign-in form no longer falls back to a POST to `/` if JavaScript is unavailable.
- Changed: Argon2id now runs asynchronously (`crypto.argon2`) so the server stays responsive; sign-in verifications are capped at four at once.
- Changed: upgrades are compare-and-swap writes, and a failed upgrade no longer fails a correct sign-in.
- Added: decoy verification for unknown emails to reduce timing differences.
- Added: rehash on login when Argon2id parameters change (`needsRehash`).
- Changed: validation errors are shown to the client; other errors return a generic message and are logged with a stack trace.
- Added: `package.json`, `.gitignore`, `demo.test.mjs` (`npm test`), startup Node version check, bash instructions.

## 1.2.0
- Added: `/api/login` now enforces real sign-in protection (IP sliding-window block, capped
  per-account backoff, no hard lockout), matching the parameters already shown in the
  Login protections simulation tab. Blocked requests get `429` with a `Retry-After` header.
  A successful sign-in clears that account's backoff; `Reset demo` also resets the limiter.
- Added: Hashcat-ready exports — `/exports/hashcat-md5.txt` (`-m 0`), `/exports/hashcat-argon2id.txt`
  and `/exports/hashcat-wrapped.txt` (`-m 34000`, PHC format) — plus `HASHCAT.md`, which records
  the verified mode numbers (34000 for Argon2, 0 for MD5) and corrects the earlier use of 3200
  (bcrypt) for Argon2id.
- Added: a "Dictionary attack exposure" panel and `/api/crack`, a local CPU dictionary attack
  (12-word built-in list) against every legacy MD5 record and one modern record, giving a live,
  in-app measurement of the project's own H1/H2 hypotheses. Clearly labeled as not a GPU
  Hashcat run.
- Added: `createLoginLimiter` (unit tested) and a server integration test suite (`server.test.mjs`)
  that spawns the real server and exercises the enforced limiter and new endpoints end to end.

## 1.2.1
- Fixed: /api/wrap, /api/benchmark and /api/crack had no concurrency limit, so several
  requests at once could stack up multiple 64 MiB Argon2 computations. Capped at 2 at a time.
- Fixed: the real rate limiter never evicted old entries, so its IP and account maps grew
  without bound over a long-running server. Expired entries are now pruned on each check,
  with a hard cap of 5000 tracked keys per map as a backstop.
- Fixed: the dictionary-attack time budget was checked after each guess instead of before,
  letting it run slightly over budget.

## 1.3.0
- Fixed: the account-enumeration timing leak. An unknown email and a known account still
  on legacy MD5 both used to answer in well under 1 ms while any Argon2id check took tens
  of milliseconds, letting a caller learn which accounts exist and which have migrated just
  from response time. Both cases now always pay one decoy Argon2id check, run in parallel
  with the real check, so timing no longer depends on account state. This was the most
  significant unresolved issue from the original review.
- Fixed: the v1.2.1 rate-limiter memory fix was incomplete. It pruned stale IP entries on
  every check but never pruned the matching account entries, so an account that failed a
  few times and was never touched again leaked forever. Account entries are now pruned the
  same way, on every check.
- Fixed: /api/wrap, /api/benchmark and /api/crack returned 400 when busy (two already
  running); they now return 503, matching /api/login's existing behavior for the same case.
- Fixed: the per-key-cap eviction sweep used to rebuild and scan the full key list on every
  single recorded failure once a map passed 5000 entries; it now only runs when the specific
  map that is actually over the cap needs trimming.
- Fixed: a race where a reset() landing mid-wrap or mid-crack could let a stale, pre-reset
  write land in a freshly reset row (possible because two different "common password"
  rows, old or new, can share the exact same algorithm and digest). wrapDormant and
  crackExposure now check a generation counter and discard stale results instead of
  committing or reporting them as current.

## 1.3.1
- Fixed: the Login protections tab described rate limiting as purely a simulation.
  It now states that /api/login enforces the same policy for real.
