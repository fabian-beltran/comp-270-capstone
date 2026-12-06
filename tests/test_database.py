"""SQLite schema tests: tables, foreign keys, audit triggers, indexes, encryption.

Run from the project folder:  python -m unittest discover -s tests -v
"""
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("PII_APP_DATA_DIR", tempfile.mkdtemp(prefix="pii-test-"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import crypto_utils as cu                 # noqa: E402
from db_server import Database, connect   # noqa: E402
from records import encrypt_record        # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
SAMPLE = {
    "person.full_name": "Jane Q. Doe",
    "person.date_of_birth": "1990-04-12",
    "person.birthplace": "Austin, USA",
    "person.ssn": "123-45-6789",
    "contact_info.email": "jane.doe@example.com",
    "financial_info.card_number": "4111111111111111",
    "health_info.diagnosis": "Seasonal allergies",
    "biometric_info.fingerprint": PNG,
    "account_info.username": "jdoe",
    "account_info.password": "Correct-Horse-9",
    "account_info.ip_address": "192.168.1.25",
}
EXPECTED_TABLES = {"person", "contact_info", "financial_info", "health_info",
                   "biometric_info", "account_info", "audit_log"}
CHILD_TABLES = EXPECTED_TABLES - {"person", "audit_log"}


class DatabaseSchemaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "test.db"
        self.db = Database(self.path)
        self.conn = self.db._conn
        self.cipher = cu.FieldCipher(os.urandom(32))

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def _insert_sample(self) -> int:
        return self.db.create_person(encrypt_record(self.cipher, SAMPLE))

    def test_all_seven_tables_exist(self):
        rows = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%'").fetchall()
        self.assertEqual({r[0] for r in rows}, EXPECTED_TABLES)

    def test_foreign_keys_enabled_on_every_connection(self):
        other = connect(self.path)
        try:
            self.assertEqual(other.execute("PRAGMA foreign_keys").fetchone()[0], 1)
        finally:
            other.close()

    def test_foreign_key_rejects_bad_person_id(self):
        for table in sorted(CHILD_TABLES):
            with self.subTest(table=table), self.assertRaises(sqlite3.IntegrityError):
                self.conn.execute(f"INSERT INTO {table} (person_id) VALUES (?)", (999999,))

    def test_insert_creates_audit_log_row(self):
        pid = self._insert_sample()
        rows = self.conn.execute(
            "SELECT action, changed_at FROM audit_log WHERE table_name = ? AND record_id = ?",
            ("person", pid)).fetchall()
        self.assertIn("INSERT", [r[0] for r in rows])
        self.assertTrue(all(r[1] for r in rows))      # changed_at filled by DEFAULT
        logged = {r[0] for r in self.conn.execute(
            "SELECT DISTINCT table_name FROM audit_log WHERE action = 'INSERT'")}
        self.assertEqual(logged, EXPECTED_TABLES - {"audit_log"})

    def test_update_and_delete_are_audited(self):
        pid = self._insert_sample()
        self.conn.execute("UPDATE person SET birthplace = ? WHERE person_id = ?",
                          (self.cipher.encrypt_text("Dallas", "person.birthplace"), pid))
        self.db.delete_person(pid)
        actions = {(r[0], r[1]) for r in self.conn.execute(
            "SELECT table_name, action FROM audit_log")}
        self.assertIn(("person", "UPDATE"), actions)
        self.assertIn(("person", "DELETE"), actions)
        self.assertIn(("account_info", "DELETE"), actions)   # cascade is audited too

    def test_audit_log_update_blocked(self):
        self._insert_sample()
        with self.assertRaises(sqlite3.DatabaseError) as ctx:
            self.conn.execute("UPDATE audit_log SET action = 'TAMPERED'")
        self.assertIn("append-only", str(ctx.exception))

    def test_audit_log_delete_blocked(self):
        self._insert_sample()
        with self.assertRaises(sqlite3.DatabaseError) as ctx:
            self.conn.execute("DELETE FROM audit_log")
        self.assertIn("append-only", str(ctx.exception))
        self.assertGreater(self.conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0], 0)

    def test_person_id_indexes_exist(self):
        indexed = set()
        for table in CHILD_TABLES:
            for _, name, *_ in self.conn.execute(f"PRAGMA index_list({table})"):
                cols = [c[2] for c in self.conn.execute(f"PRAGMA index_info({name})")]
                if cols == ["person_id"]:
                    indexed.add(table)
        self.assertEqual(indexed, CHILD_TABLES)

    def test_stored_personal_fields_are_not_plain_text(self):
        pid = self._insert_sample()
        stored = {}
        for key in SAMPLE:
            table, column = key.split(".")
            stored[key] = self.conn.execute(
                f"SELECT {column} FROM {table} WHERE person_id = ?", (pid,)).fetchone()[0]
        for key, plain in SAMPLE.items():
            value = stored[key]
            with self.subTest(field=key):
                if key == "account_info.username":
                    self.assertEqual(value, plain)                 # plain text by design
                elif key == "account_info.password":
                    self.assertTrue(value.startswith("scrypt$"))   # one-way hash
                    self.assertNotIn(plain, value)
                elif key == "biometric_info.fingerprint":
                    self.assertIsInstance(value, bytes)
                    self.assertTrue(value.startswith(b"v1:"))
                    self.assertNotIn(PNG, value)
                else:
                    self.assertTrue(value.startswith("v1:"))
                    self.assertNotIn(plain, value)
        raw = self.path.read_bytes()
        for secret in (b"Jane", b"123-45-6789", b"4111111111111111", b"Seasonal"):
            self.assertNotIn(secret, raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
