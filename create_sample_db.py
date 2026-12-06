"""Creates data/pii.db with one record of FAKE sample data.

    python create_sample_db.py

Asks for the master password (or creates one on first run), validates and
encrypts every field exactly like the GUI does, then inserts the record.
The encryption key is kept only in data/keystore.json, wrapped by the master
password; it is never written to the database.
"""
import getpass
import sys

import config
import validation as v
from crypto_utils import AuthenticationError, FieldCipher, KeyStore
from db_server import Database
from gui import make_sample_png
from records import encrypt_record

SAMPLE = {
    "person.full_name": "Jane Q. Sample",
    "person.date_of_birth": "1990-04-12",
    "person.birthplace": "Austin, USA",
    "person.ssn": "123-45-6789",
    "person.drivers_license": "D1234-5678",
    "person.passport_number": "X1234567",
    "contact_info.home_address": "100 Example St, Austin, TX 78701",
    "contact_info.phone": "+1 512 555 0147",
    "contact_info.email": "jane.sample@example.com",
    "financial_info.bank_account_number": "000123456789",
    "financial_info.card_number": "4111 1111 1111 1111",
    "financial_info.income": "72000",
    "financial_info.credit_history": "Good",
    "health_info.medical_record_number": "MRN-48213",
    "health_info.health_plan_number": "HP-99821",
    "health_info.diagnosis": "Seasonal allergies",
    "health_info.genetic_info": "No known markers",
    "account_info.username": "jsample",
    "account_info.password": "Sample-Passw0rd!",
    "account_info.ip_address": "192.168.1.25",
    "account_info.license_plate": "ABC-1234",
}


def get_data_key() -> bytes:
    keystore = KeyStore()
    if keystore.exists():
        try:
            return keystore.unlock(getpass.getpass("Master password: "))
        except AuthenticationError:
            sys.exit("Incorrect master password.")
    password = getpass.getpass("Create a master password: ")
    problems = v.password_problems(password)
    if problems:
        sys.exit("Password needs " + ", ".join(problems) + ".")
    if password != getpass.getpass("Confirm master password: "):
        sys.exit("Passwords do not match.")
    return keystore.create(password)


def main() -> int:
    cipher = FieldCipher(get_data_key())
    values = {key: v.validate_text_field(v.SPEC_BY_KEY[key], raw) for key, raw in SAMPLE.items()}
    values["biometric_info.signature"] = make_sample_png()
    database = Database(config.DB_PATH)
    try:
        person_id = database.create_person(encrypt_record(cipher, values))
    finally:
        database.close()
    print(f"Inserted sample person_id={person_id} into {config.DB_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
