"""SQLite database behind a mutual-TLS service (Python `ssl` + `sqlite3`).

The GUI never opens the database file itself. It talks to this service over
TLS 1.2+ (TLS 1.3 negotiated when available) with certificates on both
sides, which simulates a remote database server. Every request after the
handshake also needs a session token that expires when idle.

Defence in depth: the service only accepts ciphertext for PII columns, so
even a buggy or compromised client cannot store plaintext.

CERT rules applied here:
IDS00-J  Prevent SQL injection: every statement is a constant string with
         `?` placeholders; table/column names come from a fixed allow-list,
         never from the request.
IDS03-J  Do not log unsanitized user input: client-supplied text is
         stripped of CR/LF before logging, and no PII is ever logged.
IDS06-J  Exclude user input from format strings: logging uses %s
         arguments, user data is never part of the format string.
IDS14-J  Do not trust client-side values: table names, actions, record IDs
         and value formats are re-validated on the server.
"""
import hashlib
import json
import logging
import re
import socket
import sqlite3
import ssl
import struct
import threading
import time
import secrets

import config
import tls_setup

log = logging.getLogger("pii.server")

TABLES_SQL = """
CREATE TABLE IF NOT EXISTS person (
    person_id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    date_of_birth TEXT NOT NULL,
    birthplace TEXT,
    ssn TEXT,
    drivers_license TEXT,
    passport_number TEXT
);
CREATE TABLE IF NOT EXISTS contact_info (
    contact_id INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id INTEGER NOT NULL REFERENCES person(person_id) ON DELETE CASCADE,
    home_address TEXT,
    phone TEXT,
    email TEXT
);
CREATE TABLE IF NOT EXISTS financial_info (
    financial_id INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id INTEGER NOT NULL REFERENCES person(person_id) ON DELETE CASCADE,
    bank_account_number TEXT,
    card_number TEXT,
    income TEXT,
    credit_history TEXT
);
CREATE TABLE IF NOT EXISTS health_info (
    health_id INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id INTEGER NOT NULL REFERENCES person(person_id) ON DELETE CASCADE,
    medical_record_number TEXT,
    health_plan_number TEXT,
    diagnosis TEXT,
    genetic_info TEXT
);
CREATE TABLE IF NOT EXISTS biometric_info (
    biometric_id INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id INTEGER NOT NULL REFERENCES person(person_id) ON DELETE CASCADE,
    fingerprint BLOB,
    face_image BLOB,
    signature BLOB
);
CREATE TABLE IF NOT EXISTS account_info (
    account_id INTEGER PRIMARY KEY AUTOINCREMENT,
    person_id INTEGER NOT NULL REFERENCES person(person_id) ON DELETE CASCADE,
    username TEXT,
    password TEXT,
    ip_address TEXT,
    license_plate TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    table_name TEXT NOT NULL,
    action TEXT NOT NULL,
    record_id INTEGER,
    changed_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""

# Primary-key column of each data table (fixed list, never from user input).
DATA_TABLE_IDS = {
    "person": "person_id",
    "contact_info": "contact_id",
    "financial_info": "financial_id",
    "health_info": "health_id",
    "biometric_info": "biometric_id",
    "account_info": "account_id",
}


def _audit_triggers() -> str:
    """AFTER INSERT/UPDATE/DELETE triggers that write every change to audit_log."""
    parts = []
    for table, id_col in DATA_TABLE_IDS.items():
        for action, row in (("INSERT", "NEW"), ("UPDATE", "NEW"), ("DELETE", "OLD")):
            parts.append(
                f"CREATE TRIGGER IF NOT EXISTS trg_{table}_{action.lower()} "
                f"AFTER {action} ON {table} BEGIN "
                f"INSERT INTO audit_log (table_name, action, record_id) "
                f"VALUES ('{table}', '{action}', {row}.{id_col}); END;")
    return "\n".join(parts)


# Tamper control: the audit log is append-only.
AUDIT_LOCK_SQL = """
CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE is not allowed');
END;
CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: DELETE is not allowed');
END;
"""

INDEXES_SQL = "\n".join(
    f"CREATE INDEX IF NOT EXISTS idx_{table}_person_id ON {table}(person_id);"
    for table in DATA_TABLE_IDS if table != "person")

SCHEMA = TABLES_SQL + _audit_triggers() + AUDIT_LOCK_SQL + INDEXES_SQL


def connect(path=config.DB_PATH) -> sqlite3.Connection:
    """Opens the database with foreign keys enforced and creates the schema."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA secure_delete = ON")   # overwrite deleted data
    conn.executescript(SCHEMA)
    return conn

# Allow-list of tables/columns. SQL text is constant (IDS00-J).
TABLES = {
    "person": {
        "columns": ("full_name", "date_of_birth", "birthplace", "ssn",
                    "drivers_license", "passport_number"),
        "insert": "INSERT INTO person (full_name, date_of_birth, birthplace, ssn, "
                  "drivers_license, passport_number) VALUES (?, ?, ?, ?, ?, ?)",
        "select": "SELECT person_id, full_name, date_of_birth, birthplace, ssn, "
                  "drivers_license, passport_number FROM person WHERE person_id = ?",
    },
    "contact_info": {
        "columns": ("home_address", "phone", "email"),
        "insert": "INSERT INTO contact_info (person_id, home_address, phone, email) "
                  "VALUES (?, ?, ?, ?)",
        "select": "SELECT contact_id, home_address, phone, email FROM contact_info "
                  "WHERE person_id = ?",
    },
    "financial_info": {
        "columns": ("bank_account_number", "card_number", "income", "credit_history"),
        "insert": "INSERT INTO financial_info (person_id, bank_account_number, card_number, "
                  "income, credit_history) VALUES (?, ?, ?, ?, ?)",
        "select": "SELECT financial_id, bank_account_number, card_number, income, "
                  "credit_history FROM financial_info WHERE person_id = ?",
    },
    "health_info": {
        "columns": ("medical_record_number", "health_plan_number", "diagnosis", "genetic_info"),
        "insert": "INSERT INTO health_info (person_id, medical_record_number, "
                  "health_plan_number, diagnosis, genetic_info) VALUES (?, ?, ?, ?, ?)",
        "select": "SELECT health_id, medical_record_number, health_plan_number, diagnosis, "
                  "genetic_info FROM health_info WHERE person_id = ?",
    },
    "biometric_info": {
        "columns": ("fingerprint", "face_image", "signature"),
        "insert": "INSERT INTO biometric_info (person_id, fingerprint, face_image, signature) "
                  "VALUES (?, ?, ?, ?)",
        "select": "SELECT biometric_id, fingerprint, face_image, signature FROM biometric_info "
                  "WHERE person_id = ?",
    },
    "account_info": {
        "columns": ("username", "password", "ip_address", "license_plate"),
        "insert": "INSERT INTO account_info (person_id, username, password, ip_address, "
                  "license_plate) VALUES (?, ?, ?, ?, ?)",
        "select": "SELECT account_id, username, password, ip_address, license_plate "
                  "FROM account_info WHERE person_id = ?",
    },
}
CHILD_TABLES = [t for t in TABLES if t != "person"]
BLOB_COLUMNS = {"fingerprint", "face_image", "signature"}
HASHED_COLUMNS = {"password"}
PLAIN_COLUMNS = {"username"}          # stored as plain text by design
CLIENT_AUDIT_ACTIONS = {"REVEAL", "VIEW_BIOMETRIC"}

CIPHERTEXT_RE = re.compile(r"v1:[A-Za-z0-9+/]+={0,2}")
HASH_RE = re.compile(r"scrypt\$\d+\$[A-Za-z0-9+/]+={0,2}\$[A-Za-z0-9+/]+={0,2}")
USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")


class RequestError(Exception):
    """Error whose message is safe to send back to the client."""

    def __init__(self, message, code="BAD_REQUEST"):
        super().__init__(message)
        self.code = code


def sanitize_for_log(value) -> str:
    """IDS03-J: neutralise CR/LF and limit length before logging."""
    text = str(value)
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    return text[:80]


def _to_blob(token: str) -> bytes:
    # "v1:<base64>" is kept as ASCII bytes inside the BLOB column.
    return token.encode("ascii")


def _from_blob(blob) -> str:
    return blob.decode("ascii") if isinstance(blob, (bytes, bytearray)) else blob


class Database:
    def __init__(self, path=config.DB_PATH):
        self._conn = connect(path)
        self._lock = threading.Lock()

    def close(self):
        with self._lock:
            self._conn.close()

    def _audit(self, cur, table_name, action, record_id):
        # Only for app events (VIEW, REVEAL). INSERT/UPDATE/DELETE are logged by triggers.
        cur.execute("INSERT INTO audit_log (table_name, action, record_id) "
                    "VALUES (?, ?, ?)", (table_name, action, record_id))

    @staticmethod
    def _check_value(column, value):
        if value is None:
            return None
        if not isinstance(value, str):
            raise RequestError("Field values must be strings")
        if column in PLAIN_COLUMNS:
            pattern = USERNAME_RE
        else:
            pattern = HASH_RE if column in HASHED_COLUMNS else CIPHERTEXT_RE
        if not pattern.fullmatch(value):
            raise RequestError("Plaintext values are not accepted"
                               if column not in PLAIN_COLUMNS else "Invalid username")
        return _to_blob(value) if column in BLOB_COLUMNS else value

    def create_person(self, record: dict) -> int:
        if not isinstance(record, dict) or not set(record) <= set(TABLES):
            raise RequestError("Unknown table in record")
        person = record.get("person") or {}
        if not person.get("full_name") or not person.get("date_of_birth"):
            raise RequestError("Name and date of birth are required")
        rows = {}
        for table, values in record.items():
            if not isinstance(values, dict) or not set(values) <= set(TABLES[table]["columns"]):
                raise RequestError("Unknown column in record")
            rows[table] = [self._check_value(c, values.get(c)) for c in TABLES[table]["columns"]]

        with self._lock, self._conn:            # one transaction for all tables
            cur = self._conn.cursor()
            cur.execute(TABLES["person"]["insert"], rows["person"])
            person_id = cur.lastrowid
            for table in CHILD_TABLES:
                values = rows.get(table)
                if values and any(v is not None for v in values):
                    cur.execute(TABLES[table]["insert"], [person_id, *values])
        return person_id

    def list_people(self):
        with self._lock:
            cur = self._conn.execute("SELECT person_id, full_name FROM person ORDER BY person_id")
            return [{"person_id": r[0], "full_name": r[1]} for r in cur.fetchall()]

    def get_person(self, person_id: int) -> dict:
        result = {}
        with self._lock, self._conn:
            cur = self._conn.cursor()
            row = cur.execute(TABLES["person"]["select"], (person_id,)).fetchone()
            if row is None:
                raise RequestError("Record not found", code="NOT_FOUND")
            result["person"] = dict(zip(("person_id",) + TABLES["person"]["columns"], row))
            for table in CHILD_TABLES:
                row = cur.execute(TABLES[table]["select"], (person_id,)).fetchone()
                if row is None:
                    result[table] = {}
                    continue
                cols = TABLES[table]["columns"]
                result[table] = {c: (_from_blob(v) if c in BLOB_COLUMNS else v)
                                 for c, v in zip(cols, row[1:])}
            self._audit(cur, "person", "VIEW", person_id)
        return result

    def delete_person(self, person_id: int) -> None:
        with self._lock, self._conn:
            cur = self._conn.cursor()
            cur.execute("DELETE FROM person WHERE person_id = ?", (person_id,))
            if cur.rowcount == 0:
                raise RequestError("Record not found", code="NOT_FOUND")

    def log_event(self, table_name, action, record_id) -> None:
        if table_name not in TABLES or action not in CLIENT_AUDIT_ACTIONS:
            raise RequestError("Invalid audit event")
        with self._lock, self._conn:
            self._audit(self._conn.cursor(), table_name, action, record_id)

    def audit_log(self, limit: int = 200):
        with self._lock:
            cur = self._conn.execute(
                "SELECT log_id, table_name, action, record_id, changed_at FROM audit_log "
                "ORDER BY log_id DESC LIMIT ?", (limit,))
            keys = ("log_id", "table_name", "action", "record_id", "changed_at")
            return [dict(zip(keys, r)) for r in cur.fetchall()]


# ---- wire protocol: 4-byte length prefix + UTF-8 JSON -----------------------

def send_message(sock, payload: dict) -> None:
    data = json.dumps(payload).encode("utf-8")
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock, size):
    chunks, remaining = [], size
    while remaining:
        chunk = sock.recv(min(remaining, 65536))
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_message(sock):
    header = _recv_exact(sock, 4)
    if header is None:
        return None
    (size,) = struct.unpack(">I", header)
    if size > config.MAX_MESSAGE_BYTES:
        raise RequestError("Message too large")
    body = _recv_exact(sock, size)
    if body is None:
        return None
    return json.loads(body.decode("utf-8"))


def _positive_int(value, name="record_id"):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 2 ** 63:
        raise RequestError(f"Invalid {name}")
    return value


class TLSDatabaseServer:
    def __init__(self, database: Database, host=config.DB_HOST, port=0):
        tls_setup.ensure_certificates()
        self.db = database
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
        self.context.load_cert_chain(str(tls_setup.SERVER_CERT), str(tls_setup.SERVER_KEY))
        self.context.load_verify_locations(str(tls_setup.CA_CERT))
        self.context.verify_mode = ssl.CERT_REQUIRED      # mutual TLS
        self._listener = socket.create_server((host, port))
        self.host, self.port = self._listener.getsockname()[:2]
        self._sessions = {}            # sha256(token) -> last activity time
        self._sessions_lock = threading.Lock()
        self._stopping = threading.Event()

    # -- sessions --
    @staticmethod
    def _token_id(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _open_session(self) -> str:
        token = secrets.token_urlsafe(32)
        with self._sessions_lock:
            self._sessions[self._token_id(token)] = time.monotonic()
        return token

    def _check_session(self, token) -> None:
        if not isinstance(token, str) or len(token) > 100:
            raise RequestError("Session required", code="SESSION_EXPIRED")
        tid = self._token_id(token)
        with self._sessions_lock:
            last = self._sessions.get(tid)
            if last is None or time.monotonic() - last > config.SERVER_SESSION_IDLE_SECONDS:
                self._sessions.pop(tid, None)
                raise RequestError("Session expired", code="SESSION_EXPIRED")
            self._sessions[tid] = time.monotonic()

    def _close_session(self, token) -> None:
        if isinstance(token, str):
            with self._sessions_lock:
                self._sessions.pop(self._token_id(token), None)

    # -- request dispatch --
    def _dispatch(self, request: dict):
        if not isinstance(request, dict):
            raise RequestError("Malformed request")
        action = request.get("action")
        if action == "open_session":
            return {"token": self._open_session(),
                    "idle_timeout": config.SERVER_SESSION_IDLE_SECONDS}
        if action == "ping":
            return {"pong": True}
        token = request.get("token")
        if action == "close_session":
            self._close_session(token)
            return {}
        self._check_session(token)
        if action == "create_person":
            return {"person_id": self.db.create_person(request.get("record"))}
        if action == "list_people":
            return {"people": self.db.list_people()}
        if action == "get_person":
            return {"record": self.db.get_person(_positive_int(request.get("person_id")))}
        if action == "delete_person":
            self.db.delete_person(_positive_int(request.get("person_id")))
            return {}
        if action == "log_event":
            self.db.log_event(request.get("table_name"), request.get("event"),
                              _positive_int(request.get("record_id")))
            return {}
        if action == "audit_log":
            return {"entries": self.db.audit_log()}
        raise RequestError("Unknown action")

    def _handle(self, raw_sock) -> None:
        try:
            conn = self.context.wrap_socket(raw_sock, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            log.warning("TLS handshake rejected: %s", sanitize_for_log(type(exc).__name__))
            raw_sock.close()
            return
        with conn:
            log.info("TLS connection established version=%s cipher=%s",
                     conn.version(), conn.cipher()[0])
            while not self._stopping.is_set():
                try:
                    request = recv_message(conn)
                except (OSError, ValueError, RequestError):
                    break
                if request is None:
                    break
                action = sanitize_for_log(request.get("action") if isinstance(request, dict) else "?")
                try:
                    response = {"ok": True, **self._dispatch(request)}
                    log.info("request action=%s status=ok", action)
                except RequestError as exc:
                    response = {"ok": False, "code": exc.code, "error": str(exc)}
                    log.info("request action=%s status=rejected code=%s", action, exc.code)
                except Exception:   # never leak internals to the client (ERR01-J)
                    log.exception("request action=%s status=error", action)
                    response = {"ok": False, "code": "SERVER_ERROR", "error": "Request failed"}
                try:
                    send_message(conn, response)
                except OSError:
                    break

    def _serve(self) -> None:
        while not self._stopping.is_set():
            try:
                raw_sock, _ = self._listener.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(raw_sock,), daemon=True).start()

    def start(self) -> None:
        threading.Thread(target=self._serve, daemon=True, name="tls-db-server").start()
        log.info("TLS database service listening on %s:%s", self.host, self.port)

    def stop(self) -> None:
        self._stopping.set()
        self._listener.close()
