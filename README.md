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
| **4.1.1** TLS / secure session and database management (≥1 API) | Python **`ssl`** API: TLS 1.2 minimum (TLS 1.3 negotiated), **mutual TLS** with a private CA, host name verification; **`secrets`** API for session tokens (stored as SHA-256, 15-minute idle expiry); GUI auto-locks after 5 min; master password locks out after 5 failures; **`sqlite3`** with parameterised queries, foreign keys, audit triggers, an append-only audit log, `person_id` indexes and `secure_delete` (see *Database*) | `db_server.py`, `db_client.py`, `tls_setup.py` |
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

## Database

SQLite through Python's built-in `sqlite3` module. The file is `data/pii.db`,
and it is created on first run. The schema, triggers and indexes are defined in
`db_server.py` (`TABLES_SQL`, `_audit_triggers`, `AUDIT_LOCK_SQL`,
`INDEXES_SQL`). Every connection is opened with `db_server.connect()`, which
turns on `PRAGMA foreign_keys = ON` and `PRAGMA secure_delete = ON`.

### Tables

Every id column is `INTEGER PRIMARY KEY AUTOINCREMENT`. In every child table,
`person_id` is `INTEGER NOT NULL REFERENCES person(person_id) ON DELETE CASCADE`.

| Table | Columns | Stored as |
|---|---|---|
| `person` | `person_id`, `full_name`, `date_of_birth`, `birthplace`, `ssn`, `drivers_license`, `passport_number` | all TEXT, encrypted |
| `contact_info` | `contact_id`, `person_id`, `home_address`, `phone`, `email` | all TEXT, encrypted |
| `financial_info` | `financial_id`, `person_id`, `bank_account_number`, `card_number`, `income`, `credit_history` | all TEXT, encrypted |
| `health_info` | `health_id`, `person_id`, `medical_record_number`, `health_plan_number`, `diagnosis`, `genetic_info` | all TEXT, encrypted |
| `biometric_info` | `biometric_id`, `person_id`, `fingerprint`, `face_image`, `signature` | BLOB, encrypted bytes |
| `account_info` | `account_id`, `person_id`, `username`, `password`, `ip_address`, `license_plate` | `username` plain text, `password` scrypt hash, the rest TEXT, encrypted |
| `audit_log` | `log_id`, `table_name`, `action`, `record_id`, `changed_at TEXT DEFAULT CURRENT_TIMESTAMP` | plain text, never contains personal data |

SQLite also creates an internal `sqlite_sequence` table because of `AUTOINCREMENT`.

### Constraints

| Constraint | Detail |
|---|---|
| **Foreign keys** | Every `person_id` references `person(person_id)`. An insert with a `person_id` that doesn't exist is rejected. Deleting a person deletes the rows linked to it (`ON DELETE CASCADE`). |
| **Audit triggers** | 18 triggers, named `trg_<table>_insert`, `trg_<table>_update` and `trg_<table>_delete`, on the six data tables. Each writes `(table_name, action, record_id)` to `audit_log` after every change, including rows removed by the cascade. |
| **Tamper control** | `trg_audit_log_no_update` and `trg_audit_log_no_delete` are BEFORE triggers that stop any UPDATE or DELETE on `audit_log` with `RAISE(ABORT, 'audit_log is append-only ...')`. |
| **Indexes** | `idx_<table>_person_id` on `person_id` in each of the five child tables. |
| **Parameterized queries** | Every statement is a constant string with `?` placeholders (IDS00-J). |

The application also writes `VIEW`, `REVEAL` and `VIEW_BIOMETRIC` rows to
`audit_log` when someone opens a record or reveals a field.

### Encryption at rest

- Each personal field is encrypted with **AES-256-GCM** (`cryptography` library, `crypto_utils.FieldCipher`) in the GUI, before it is sent to the database. A stored value looks like `v1:<base64 nonce + ciphertext + tag>`. The `table.column` name is bound in as associated data, so a value moved to another column fails to decrypt.
- Biometric images are encrypted the same way and kept in BLOB columns.
- `username` is stored in plain text, as required. `password` is a one-way **scrypt** hash with a random salt, so it can't be decrypted.
- The database service refuses any value in a personal-data column that isn't ciphertext.
- **Key handling:** the 256-bit data key is never written to the database. It is wrapped by a key derived from the master password with scrypt and saved in `data/keystore.json`. `.gitignore` excludes `data/`, `*.db`, `keystore.json` and `*.key`, so the database, key store and TLS private keys are never committed.

### Create a sample database

```bash
python create_sample_db.py
```

The script asks for the master password (on first run it creates one), then
validates, encrypts and inserts one record of **fake** data into `data/pii.db`.
Open that file in **DB Browser for SQLite**:

- **Database Structure** tab: the 7 tables, 20 triggers and 5 indexes.
- **Browse Data** tab: `person` shows `v1:...` ciphertext. `account_info` shows the plain username and the `scrypt$...` hash. `audit_log` shows the INSERT rows written by the triggers.
- **Execute SQL** tab: `DELETE FROM audit_log;` fails with "audit_log is append-only".

## Run it (first time setup)

```bash
python -m venv venv
# Windows: venv\Scripts\activate      macOS/Linux: source venv/bin/activate
pip install -r requirements.txt
python create_sample_db.py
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
| `db_server.py` | SQLite schema (7 tables, triggers, indexes), mutual-TLS service, sessions |
| `db_client.py` | TLS client used by the GUI |
| `tls_setup.py` | Generates the local CA, server and client certificates |
| `create_sample_db.py` | Creates `data/pii.db` with one record of fake data |
| `tests/test_backend.py` | 18 tests for encryption, validation, TLS and SQL safety |
| `tests/test_database.py` | 9 tests for tables, foreign keys, audit triggers, indexes and encryption at rest |

## Known limitations

- Python cannot reliably wipe memory, so the vault limits how long plaintext lives but cannot guarantee it is erased.
- The certificates come from a local self-signed CA. A real deployment would use the organisation's CA, and the database would run on a separate host.
- The SQLite file itself is not encrypted; individual fields are. SQLCipher could add whole-file encryption.
