# Password Migration Lab

Password Migration Lab demonstrates how a service can move from unsalted MD5 to Argon2id while users keep their existing passwords. The Northline sign-in page verifies synthetic credentials. A separate backend monitor shows which algorithm handled each sign-in and how the stored record changed.

For the five-minute walkthrough, see the [presenter guide](PRESENTER.md).

## Quick start

From this directory, run the demo with Node.js 24.7 or later. It uses built-in Node.js modules (`node:crypto`, `node:sqlite`, `node:http`) and runs offline with no package installation.

```powershell
node server.mjs
```

```bash
node server.mjs            # or: npm start
DEMO_PORT=19000 node server.mjs
```

If Node.js is older than 24.7, the server stops at startup with a message naming the required version. Run the tests with `npm test`.

Open [Northline sign-in](http://127.0.0.1:18787/) and the [backend monitor](http://127.0.0.1:18787/monitor). The server listens on `127.0.0.1`. To choose a different port, set `$env:DEMO_PORT` before starting it. The database and event history are held in memory and are recreated on restart.

## Architecture

```mermaid
flowchart LR
  Login["Northline sign-in"] -->|"Submit demo credentials"| Server["Node.js HTTP server"]
  Monitor["Backend monitor"] -->|"Poll state or run a demo action"| Server
  Server --> Core["Migration and verification"]
  Core --> DB[("In-memory SQLite")]
  Core --> Events["In-memory event history"]
  DB --> Exports["TSV and SQLite snapshots"]
```

| Component | Role |
| --- | --- |
| [`login.html`](login.html) and [`login.js`](login.js) | Render the sign-in form, offer Alex and Sam demo credentials, submit to `POST /api/login`, and show the result. |
| [`index.html`](index.html) and [`app.js`](app.js) | Render the backend monitor, poll `GET /api/state` roughly every 650 ms, and update the event trace, counters, and credential ledger when the state changes. |
| [`server.mjs`](server.mjs) | Serves both pages, validates incoming requests, and routes authentication, monitor actions, and exports. |
| [`demo.mjs`](demo.mjs) | Seeds SQLite, verifies and upgrades hashes, wraps dormant records, and builds the event history. It also runs the benchmark and rate-limit simulations. |

## Credential lifecycle

The `credentials` table starts with 12 synthetic accounts and an unsalted MD5 digest for each. Two accounts, Alex and Sam, are available on the sign-in page. **Group order** selects one of four fixture profiles using the group number modulo four. **Reset demo** rebuilds the credential table and event history.

Each row stores an algorithm flag, a binary digest, and any salt and cost parameters. At sign-in, the server reads the flag to decide how to verify the submitted password.

| Stored algorithm | Verification | What happens after a match |
| --- | --- | --- |
| `md5` | Compute MD5 of the submitted password and compare it with the stored digest. | Replace the row's credential fields with direct Argon2id using a fresh salt. |
| `wrapped` | Compute MD5 of the submitted password, then apply Argon2id to the 16-byte binary MD5 digest using the stored salt and parameters. | Replace the wrapper with direct Argon2id of the submitted password using a fresh salt. |
| `argon2id` | Apply Argon2id to the submitted password using the stored salt and parameters. | Record the successful sign-in. If the stored parameters differ from the current settings, replace the record with a fresh one (rehash on login). Otherwise retain it. |

A wrong password produces a rejection event and leaves the credential record intact. An unknown email also runs one decoy Argon2id verification, so response time does not reveal whether an account exists.

Argon2id runs asynchronously on the Node.js thread pool, so the monitor keeps updating during a verification or the benchmark. At most four sign-in verifications run at once; additional requests receive a 503. Upgrades are compare-and-swap writes: a row is replaced only if it still holds the record that was verified, so two simultaneous sign-ins cannot overwrite each other. If an upgrade write fails after a correct password, the sign-in still succeeds and the old record is retried at the next sign-in.

`/api/login` enforces real sign-in protection, using the same policy shown in the simulation tab: an IP is blocked for up to 5 minutes after 10 failures, and an account is delayed with doubling backoff (2 s, 4 s, 8 s, 16 s, capped at 30 s) after 5 failures in 15 minutes, with no hard lockout. A blocked request receives `429 Too Many Requests` with a `Retry-After` header. A successful sign-in clears that account's backoff. **Login protections → Replay scenarios** still runs the fixed, fast virtual-clock replay for illustration; it does not call the real limiter. **Wrap dormant accounts** updates eligible MD5 rows in one SQLite transaction. It uses the existing digest as the Argon2id input, so it works before the user returns. Wrapping replaces the raw MD5 digest in the current record. A previously exported copy still contains the original digest.

Every new Argon2id record uses 65,536 KiB of memory, three passes, four lanes, a 32-byte output, and a fresh random 16-byte salt.

## Monitor and exports

The monitor shows the latest backend event and its steps, a timestamped history, counts by storage algorithm, and truncated digest and salt previews. The event history and both exports omit submitted passwords.

- **Open full hash file** renders the current database rows as tab-separated text with full hexadecimal digests, salts, and algorithm settings. Refresh the file tab after a migration to see the new values.
- **Download SQLite snapshot** creates a point-in-time copy of the in-memory database. Open the `credentials` table in a SQLite viewer. The file name includes the demo's event revision so you can distinguish before and after copies.

## Benchmark and login protection scenarios

**Verification cost** measures elapsed time for verifying the same known synthetic credential with MD5 and Argon2id. The monitor reports the median per-check time across five batches for each algorithm. The separate salt comparison demonstrates why two Argon2id records for the same password can have different digests. The results describe verification latency on the machine running the demo.

**Login protections** replays fixed single-source, distributed-source, and shared-IP scenarios using a virtual clock. The simulation models a five-minute IP window with a threshold of 10 failures and a 15-minute account window with backoff after five failures. Account backoff starts at two seconds and caps at 30 seconds. The results show which attempts reach verification, which are deferred, and how long the legitimate user waits.

The sign-in form verifies credentials and displays a confirmation without creating a persistent session. The throttling policy runs as a standalone simulation. The monitor's production architecture section describes how the proposal uses TLS, Redis, and private database access. The demo implements the Argon2id path and uses fixed-credential verification measurements for the comparison.

## Cracking the exported hashes with Hashcat

The monitor's **Credential records** panel exports two Hashcat-ready files, and a third is available directly from the server:

| File | Hashcat mode | Contents |
|---|---|---|
| `/exports/hashcat-md5.txt` | `-m 0` (MD5) | `id:hex` for every legacy record |
| `/exports/hashcat-argon2id.txt` | `-m 34000` (Argon2) | `id:$argon2id$...` PHC string for every direct Argon2id record |
| `/exports/hashcat-wrapped.txt` | `-m 34000` (Argon2), see note below | `id:$argon2id$...` PHC string for every wrapped record |

Mode numbers were checked against the Hashcat 7.0.0 documentation, where Argon2 is listed as mode 34000 and MD5 as mode 0. **Mode 3200 is bcrypt**, not Argon2id, and this project has no bcrypt fallback, so mode 3200 does not apply to anything it exports. Before relying on these numbers, confirm them against the build you actually run:

```
hashcat --version
hashcat -hh | grep -i argon2
```

A **wrapped** record is `Argon2id(MD5(password), salt)`, not `Argon2id(password, salt)`. Standard Hashcat mode 34000 tries a wordlist directly as the Argon2id message, so it will not find the original password against a wrapped record; it can only recover the record if the attacker guesses the 32-byte MD5 digest itself, which a password wordlist will not contain. To attack a wrapped record with the original password dictionary, hash each candidate with MD5 first (for example `--module`-based preprocessing, or a small script that MD5s a wordlist and feeds the result to Hashcat as raw bytes via `--hex-wordlist`), then run mode 34000 against that transformed list. This project does not automate that step.

Example run against the direct Argon2id export:

```
hashcat -m 34000 -a 0 --username /path/to/hashcat-argon2id.txt wordlist.txt
hashcat -b -m 0        # benchmark MD5
hashcat -b -m 34000     # benchmark Argon2id
```

## Dictionary attack exposure (in the app)

The **Verification cost** tab's **Run dictionary attack** button runs a small built-in wordlist (12 entries, including the demo's own common password) against every legacy MD5 record, then against one modern record, with a short time budget. This is a local CPU dictionary attack calibrated to this app's own Argon2id parameters — **not** a GPU Hashcat run — and exists to show the order-of-magnitude difference directly in the running demo:

- MD5: every weak/common record is typically recovered in well under a millisecond.
- Argon2id: the same 12-word list against one record takes on the order of hundreds of milliseconds to a few seconds on ordinary hardware, and only succeeds within the budget if the exact password is in the wordlist.

This gives a live, honest measurement of this project's hypotheses: H1 (MD5 falls immediately), H2 (Argon2id's guess rate collapses), while H3 (wrapped records protect dormant accounts at Argon2id cost) is demonstrated by the wrap-then-login flow, not by this button. For GPU-scale, standards-grade numbers, use the real Hashcat run above.

## Design notes and limits

- **Account backoff can lock out the real user.** The distributed-source and single-source simulations show the legitimate user waiting because the account itself is in backoff, even from a different IP. A production design should weigh this denial-of-service trade-off, for example by keying backoff on account plus a known device.
- **Rehash on login.** With a persistent database, raising the cost settings in `demo.mjs` would upgrade direct Argon2id users with older parameters at their next sign-in (see `needsRehash`). This demo's database is in memory and is rebuilt on every restart, so the behavior is covered by a unit test rather than shown live.
- **Not implemented here.** Records use separate columns rather than a self-describing PHC string (PHC strings are generated only for the Hashcat exports below). There is no server-side secret (pepper). Production dormant accounts also need a plan for users who never return, such as a forced reset after a set period.
