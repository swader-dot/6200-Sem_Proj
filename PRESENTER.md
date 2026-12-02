# Password Migration Lab Presenter Guide

Start the demo using the [README](README.md#quick-start). Open the [Northline sign-in page](http://127.0.0.1:18787/) and the [backend monitor](http://127.0.0.1:18787/monitor) in separate windows for a side-by-side presentation.

## Five-minute presentation

1. Open **Migration** in the monitor. Show the 12 legacy records and the matching digest previews for accounts in the common-password cohort. If you know your registration number, enter it in **Group order** and click **Reset demo**. The proposal specifies group order modulo four. For the demo, profiles 0–3 seed 3, 6, 9, and 2 common-password records respectively.
2. On the sign-in page, open **Demo accounts** and fill Alex's details. Submit a wrong password first, then use the supplied demo password. The monitor automatically shows the failed check and then the successful check. Watch Alex's unsalted digest turn into a direct Argon2id record with a fresh salt.
3. In the monitor, click **Wrap dormant accounts**. Return to the sign-in form and submit Sam's demo credentials. The batch wraps six eligible records using their stored binary MD5 digests as inputs. Sam's sign-in verifies the wrapper and replaces it with direct Argon2id. The raw digest is overwritten in the active SQLite row. An earlier leaked copy would still expose the legacy digest.
4. Open **Verification cost** and click **Run local benchmark**. Compare the median elapsed time per check and the salt comparison. These measurements use a known credential on the presentation machine. Then click **Run dictionary attack**: the same built-in 12-word list cracks the legacy MD5 records instantly but takes far longer, and usually fails within the budget, against the Argon2id record. Say plainly that this is a local CPU measurement, not a GPU Hashcat run — see `HASHCAT.md` for that.
5. Open **Login protections** and replay **Single source**, **Distributed sources**, and **Shared IP**. Compare checked and deferred attempts and how long the valid user waits. The trace uses a virtual clock. In the shared-IP case the valid user eventually signs in after the IP window moves. Say explicitly that this is the real policy: `/api/login` enforces the same IP block and account backoff live, so the sign-in form itself will start refusing attempts after enough wrong passwords on one account. You can show this by submitting a wrong password 5–6 times in a row on the sign-in page and reading the delayed-retry message that appears.

## Inspect the actual hashes

Under **Credential records**, click **Open full hash file** to see the current SQLite rows as tab-separated text, including full digests in hexadecimal, salts and Argon2id parameters. Refresh that tab after a login or a wrap operation to see the new values.

Click **Download SQLite snapshot** to save the database at that point in the demo. In a SQLite viewer, open the `credentials` table. The digest and salt columns are stored as binary values. To display them in hexadecimal in the viewer, run the following query.

```sql
SELECT name, algorithm, lower(hex(digest)) AS digest_hex,
       lower(hex(salt)) AS salt_hex, memory, passes, parallelism
FROM credentials;
```

Save one snapshot before the first login and another after to show exactly which row changed. Both exports contain only synthetic credential records and omit plaintext passwords.
