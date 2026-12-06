"""Backend tests: encryption, validation, TLS service, SQL safety.

Run from the project folder:  python -m unittest discover -s tests -v
"""
import os
import sqlite3
import ssl
import socket
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="pii-test-")
os.environ["PII_APP_DATA_DIR"] = _TMP
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config                                    # noqa: E402
import crypto_utils as cu                        # noqa: E402
import validation as v                           # noqa: E402
from db_client import DBError, SecureDBClient    # noqa: E402
from db_server import Database, TLSDatabaseServer  # noqa: E402
from records import decrypt_record, encrypt_record  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64

SAMPLE = {
    "person.full_name": "Jane Q. Doe",
    "person.date_of_birth": "1990-04-12",
    "person.ssn": "123-45-6789",
    "financial_info.card_number": "4111111111111111",
    "financial_info.credit_history": "Good",
    "account_info.username": "jdoe",
    "account_info.password": "Correct-Horse-9",
    "biometric_info.signature": PNG,
}


class CryptoTests(unittest.TestCase):
    def test_keystore_roundtrip_and_wrong_password(self):
        ks = cu.KeyStore(Path(_TMP) / "ks_test.json")
        dek = ks.create("Master-Pass-123!")
        self.assertEqual(ks.unlock("Master-Pass-123!"), dek)
        with self.assertRaises(cu.AuthenticationError):
            ks.unlock("wrong-password")
        self.assertNotIn(dek.hex(), ks.path.read_text())

    def test_field_cipher_binds_column(self):
        c = cu.FieldCipher(os.urandom(32))
        token = c.encrypt_text("123-45-6789", "person.ssn")
        self.assertNotIn("6789", token)
        self.assertEqual(c.decrypt_text(token, "person.ssn"), "123-45-6789")
        with self.assertRaises(Exception):
            c.decrypt_text(token, "person.passport_number")   # moved column -> fails

    def test_password_hash(self):
        h = cu.hash_account_password("Correct-Horse-9")
        self.assertTrue(cu.verify_account_password("Correct-Horse-9", h))
        self.assertFalse(cu.verify_account_password("nope", h))

    def test_session_vault_clear(self):
        vault = cu.SessionVault()
        vault.put("x", "secret")
        self.assertEqual(vault.get_text("x"), "secret")
        vault.clear()
        self.assertFalse(vault.has("x"))


class ValidationTests(unittest.TestCase):
    def spec(self, key):
        return v.SPEC_BY_KEY[key]

    def test_normalize_before_validate(self):
        # Full-width digits normalise to ASCII before the SSN check (IDS01-J)
        self.assertEqual(v.validate_text_field(self.spec("person.ssn"), "１２３-４５-６７８９"),
                         "123-45-6789")

    def test_rejects(self):
        bad = {
            "person.ssn": "000-12-3456",
            "financial_info.card_number": "4111111111111112",
            "contact_info.email": "not-an-email",
            "person.full_name": "Robert'); DROP TABLE person;--",
            "account_info.password": "short",
            "financial_info.credit_history": "Amazing",
            "person.date_of_birth": "2999-01-01",
        }
        for key, value in bad.items():
            with self.subTest(key=key), self.assertRaises(v.ValidationError):
                v.validate_text_field(self.spec(key), value)

    def test_required(self):
        with self.assertRaises(v.ValidationError):
            v.validate_text_field(self.spec("person.full_name"), "   ")
        self.assertIsNone(v.validate_text_field(self.spec("person.ssn"), ""))

    def test_masking(self):
        self.assertEqual(v.mask_value("ssn", "123-45-6789"), "***-**-6789")
        self.assertEqual(v.mask_value("card_number", "4111111111111111"), "•••• 1111")

    def test_image_magic_bytes(self):
        fake = Path(_TMP) / "fake.png"
        fake.write_bytes(b"MZ not really an image")
        with self.assertRaises(v.ValidationError):
            v.read_biometric_file(str(fake))
        real = Path(_TMP) / "real.png"
        real.write_bytes(PNG)
        self.assertEqual(v.read_biometric_file(str(real)), PNG)


class ServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = Database(config.DB_PATH)
        cls.server = TLSDatabaseServer(cls.db)
        cls.server.start()
        cls.cipher = cu.FieldCipher(os.urandom(32))
        cls.client = SecureDBClient(cls.server.host, cls.server.port)
        cls.client.connect()
        cls.client.open_session()

    @classmethod
    def tearDownClass(cls):
        cls.client.close()
        cls.server.stop()

    def test_tls_version(self):
        info = self.client.tls_info()
        self.assertIn(info["version"], ("TLSv1.2", "TLSv1.3"))

    def test_roundtrip_and_ciphertext_at_rest(self):
        pid = self.client.create_person(encrypt_record(self.cipher, SAMPLE))
        plain = decrypt_record(self.cipher, self.client.get_person(pid))
        self.assertEqual(plain["person.ssn"], "123-45-6789")
        self.assertEqual(plain["biometric_info.signature"], PNG)
        self.assertTrue(cu.verify_account_password("Correct-Horse-9", plain["account_info.password"]))
        raw = Path(config.DB_PATH).read_bytes()
        for secret in (b"123-45-6789", b"4111111111111111", b"Jane", b"Correct-Horse"):
            self.assertNotIn(secret, raw)

    def test_server_rejects_plaintext(self):
        record = {"person": {"full_name": "Jane Doe", "date_of_birth": "1990-01-01"}}
        with self.assertRaises(DBError):
            self.client.create_person(record)

    def test_server_rejects_unknown_columns(self):
        record = encrypt_record(self.cipher, SAMPLE)
        record["person"]["ssn; DROP TABLE person"] = record["person"]["ssn"]
        with self.assertRaises(DBError):
            self.client.create_person(record)

    def test_sql_injection_id(self):
        with self.assertRaises(DBError):
            self.client.get_person("1 OR 1=1")

    def test_audit_log(self):
        pid = self.client.create_person(encrypt_record(self.cipher, SAMPLE))
        self.client.log_event("person", "REVEAL", pid)
        with self.assertRaises(DBError):
            self.client.log_event("person; --", "REVEAL", pid)
        actions = {(e["action"], e["record_id"]) for e in self.client.audit_log()}
        self.assertIn(("INSERT", pid), actions)
        self.assertIn(("REVEAL", pid), actions)

    def test_delete_cascades(self):
        pid = self.client.create_person(encrypt_record(self.cipher, SAMPLE))
        self.client.delete_person(pid)
        conn = sqlite3.connect(str(config.DB_PATH))
        n = conn.execute("SELECT COUNT(*) FROM financial_info WHERE person_id = ?", (pid,)).fetchone()[0]
        conn.close()
        self.assertEqual(n, 0)

    def test_no_session_rejected(self):
        other = SecureDBClient(self.server.host, self.server.port)
        other.connect()
        with self.assertRaises(DBError):
            other.list_people()
        other.close()

    def test_client_without_certificate_rejected(self):
        ctx = ssl.create_default_context(cafile=str(Path(config.CERT_DIR) / "ca.crt"))
        raw = socket.create_connection((self.server.host, self.server.port), timeout=5)
        try:
            with self.assertRaises((ssl.SSLError, OSError, ConnectionError)):
                s = ctx.wrap_socket(raw, server_hostname="localhost")
                s.sendall(b"\x00\x00\x00\x02{}")
                if not s.recv(10):
                    raise ConnectionError("closed")
        finally:
            raw.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
