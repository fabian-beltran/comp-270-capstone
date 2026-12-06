# Secure PII Manager

A Python/Tkinter desktop GUI for entering and viewing personal data
(identity, contact, financial, health, biometric and account data). It stores
the data in an SQLite database with seven tables, and every layer is secured.

```
 Tkinter GUI ──(mutual TLS 1.3, session token)──► TLS DB service ──► SQLite (pii.db)
   │  validate → encrypt (AES-256-GCM)                │ re-validates, ciphertext only
   └─ SessionVault (in-memory encryption)             └─ audit_log
```

The database service runs on `127.0.0.1` inside the same program. It stands in
for a remote database server, so the GUI only reaches SQLite through a TLS
connection.

## Requirements and where each is met

| Requirement | How it is met | Where |
|---|---|---|
| **4.1** GUI with secure input of the shortlisted fields | One form tab per table; sensitive fields masked (`•`) while typing, with a *Show* toggle that re-hides after 10 s; copy and cut blocked on masked fields; allow-list validation; stored values shown masked (`***-**-6789`, `•••• 1111`) and revealed one at a time | `gui.py`, `validation.py` |
| **4.1.1** TLS / secure session and database management (≥1 API) | Python **`ssl`** API: TLS 1.2 minimum (TLS 1.3 negotiated), **mutual TLS** with a private CA, host name verification; **`secrets`** API for session tokens (stored as SHA-256, 15-minute idle expiry); GUI auto-locks after 5 min; master password locks out after 5 failures; **`sqlite3`** with parameterised queries, foreign keys and `secure_delete` | `db_server.py`, `db_client.py`, `tls_setup.py` |
| **4.1.2** Encryption library for stored and in-session data (≥1) | **`cryptography`** library: AES-256-GCM per field (the column name is bound in as associated data); envelope encryption with a random data key wrapped by **scrypt**(master password); `SessionVault` keeps in-session values encrypted under a per-login key that is discarded at logout; account passwords stored as scrypt hashes | `crypto_utils.py`, `records.py` |
| **4.1.3** At least three SEI CERT secure coding rules | Six rules applied (table below) | see below |
| **4.1.4** OWASP scanner output | Bandit (on OWASP's list of source code analysis tools) | see *Scanning* |

### SEI CERT rules applied (Input Validation and Data Sanitization, IDS)

| Rule | Implementation |
|---|---|
| **IDS00-J** Prevent SQL injection | Every SQL statement is a constant string with `?` placeholders. Table and column names come from a fixed allow-list and never from input (`db_server.py`). |
| **IDS01-J** Normalize strings before validating them | Every input goes through `unicodedata.normalize("NFKC")` before any check, so full-width or look-alike characters cannot get past the patterns (`validation.normalize`). |
| **IDS03-J** Do not log unsanitized user input | Client-supplied text has CR/LF stripped and is truncated before logging; no personal data is ever logged (`sanitize_for_log`). |
| **IDS06-J** Exclude unsanitized user input from format strings | Logging always uses `%s` arguments; user data is never part of a format string. |
| **IDS11-J** Perform any string modifications before validation | Trimming, upper-casing and separator removal happen first, then the allow-list check. |
| **IDS14-J** Do not trust the contents of hidden form fields | The server re-validates everything the GUI sends: it accepts only ciphertext in PII columns and only known tables, columns, actions and IDs. Choice fields are re-checked against their allow-list, and uploaded images are checked by magic bytes, not by extension. |

## Run it

```bash
python -m venv venv
# Windows: venv\Scripts\activate      macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
python main.py
```

1. On first launch, create a master password (at least 12 characters with upper, lower, digit and symbol).
2. In **New record**, click **Fill sample (fake) data**, then **Validate, encrypt & save**.
3. In **Records**, select the person, select a field and click **Reveal**. The value is shown for 10 seconds and the reveal is audited.
4. Look at the **Audit log** and **Security** tabs. The Security tab shows the live TLS version and cipher, which is good for screenshots.

On first run, the program creates `data/` with the database, the wrapped key and
the TLS certificates. This folder is in `.gitignore`. To start over, delete
`data/`.

Tests: `python -m unittest discover -s tests -v`

## Scanning (OWASP: Bandit)

```bash
pip install -r requirements-dev.txt
bandit -r . -x ./venv,./tests -f html -o bandit_report.html
bandit -r . -x ./venv,./tests -f txt  -o bandit_report.txt
```

`tests/` is excluded because it contains dummy credentials on purpose.

## Push to GitHub

```bash
git init
git add .
git commit -m "Secure PII Manager: TLS, AES-GCM, CERT rules, Bandit scan"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/YOUR-REPO.git
git push -u origin main
```

Run `git status` before committing to confirm that nothing from `data/` is listed.

## Files

| File | Purpose |
|---|---|
| `main.py` | Entry point: starts the TLS service, connects, opens the GUI |
| `gui.py` | Tkinter screens: unlock, new record, records, audit log, security |
| `validation.py` | Field definitions, normalisation, allow-list validators, masking |
| `crypto_utils.py` | Key store, AES-GCM field cipher, password hashing, SessionVault |
| `records.py` | Encrypts form values into records and decrypts them back |
| `db_server.py` | SQLite schema (7 tables), mutual-TLS service, sessions, audit |
| `db_client.py` | TLS client used by the GUI |
| `tls_setup.py` | Generates the local CA, server and client certificates |
| `tests/test_backend.py` | 18 tests for encryption, validation, TLS and SQL safety |

## Known limitations

- Python cannot reliably wipe memory, so the vault limits how long plaintext lives but cannot guarantee it is erased.
- The certificates come from a local self-signed CA. A real deployment would use the organisation's CA, and the database would run on a separate host.
- The SQLite file itself is not encrypted; individual fields are. SQLCipher could add whole-file encryption.
