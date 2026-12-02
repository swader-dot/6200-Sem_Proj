# Verifying hashes with Hashcat

This file is the single source of truth for Hashcat mode numbers used in this project and
the final report. Check it against the build you actually run before quoting any number.

## Verified mode numbers (Hashcat 7.0.0 documentation)

| Algorithm | Mode | Notes |
|---|---|---|
| MD5 (raw, unsalted) | `-m 0` | Matches this project's legacy records exactly: 32 hex chars. |
| Argon2 (Argon2i/Argon2d/Argon2id) | `-m 34000` | The variant, memory, time and parallelism come from the PHC string itself. |
| bcrypt | `-m 3200` | **Not Argon2id.** This project has no bcrypt fallback, so this mode does not apply to anything exported here. Earlier drafts of the proposal incorrectly used 3200 for Argon2id. |

Confirm on your own machine before the report is final:

```
hashcat --version
hashcat -hh | grep -i argon2
hashcat -hh | grep -i -w 0     # MD5
```

Record the exact `hashcat --version` output in the final report, next to the mode numbers above.

## Exporting hashes from the running demo

Start the server (`node server.mjs`), then:

```
curl -o md5.txt       http://127.0.0.1:18787/exports/hashcat-md5.txt
curl -o argon2id.txt  http://127.0.0.1:18787/exports/hashcat-argon2id.txt
curl -o wrapped.txt   http://127.0.0.1:18787/exports/hashcat-wrapped.txt
```

Each line is `id:hash`. The MD5 file is plain hex. The Argon2id files are PHC strings
(`$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`), which Hashcat mode 34000 reads directly.

Create at least one direct Argon2id record before exporting, by signing in as Alex or Sam
at `http://127.0.0.1:18787/` with the password `demo-shared-password`. Wrap dormant accounts
from the monitor (`http://127.0.0.1:18787/monitor`) to populate the wrapped export.

## Running the attacks

```
hashcat -m 0     -a 0 --username md5.txt       wordlist.txt
hashcat -m 34000 -a 0 --username argon2id.txt  wordlist.txt

# Benchmarks (no hash file needed):
hashcat -b -m 0
hashcat -b -m 34000
```

Record, for the final report: the exact command, the Hashcat version, the GPU/CPU used,
guesses/second for each mode, and which records (if any) were recovered within your time
budget.

## The wrapped-record limitation

A **wrapped** record stores `Argon2id(MD5(password), salt)`, not `Argon2id(password, salt)`.
Hashcat mode 34000 tries each wordlist entry directly as the Argon2id input, so it will not
recover the original password from a wrapped record — it would only find the 32-byte MD5
digest itself, which is not in a password wordlist.

To attack a wrapped record with an ordinary password wordlist, MD5 the wordlist first and
feed the raw 16-byte digests to Hashcat as the "words", for example:

```
# Produce one MD5 digest per line, as raw bytes expressed in hex (one way to do this):
python3 -c "
import hashlib
with open('wordlist.txt') as f, open('wordlist.md5hex', 'w') as out:
    for line in f:
        pw = line.rstrip('\n')
        out.write(hashlib.md5(pw.encode()).hexdigest() + '\n')
"
hashcat -m 34000 -a 0 --username wrapped.txt --hex-wordlist wordlist.md5hex
```

This project does not automate that preprocessing step; treat it as a manual, documented
part of the Day 3 schedule item, and confirm the `--hex-wordlist` flag name against your
installed Hashcat version, since flag names can change between releases.

## What this project's in-app "dictionary attack" button is NOT

The **Run dictionary attack** button in the monitor's Verification cost tab is a local CPU
dictionary attack against the running Node.js process, calibrated to this app's own Argon2id
parameters. It demonstrates the same order-of-magnitude slowdown, but it is not a GPU Hashcat
run and its numbers should not be quoted as Hashcat benchmarks in the final report. Use the
real `hashcat -b` commands above for any number that needs to be defensible.
