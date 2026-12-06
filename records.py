"""Turns validated form values into encrypted records and back."""
from crypto_utils import FieldCipher, hash_account_password
from db_server import BLOB_COLUMNS, HASHED_COLUMNS, PLAIN_COLUMNS, TABLES


def encrypt_record(cipher: FieldCipher, values: dict) -> dict:
    """values: {"table.column": str | bytes | None} -> {table: {column: token}}"""
    record = {table: {} for table in TABLES}
    for key, value in values.items():
        if value is None:
            continue
        table, column = key.split(".", 1)
        if column in PLAIN_COLUMNS:
            record[table][column] = value
        elif column in HASHED_COLUMNS:
            record[table][column] = hash_account_password(value)
        elif column in BLOB_COLUMNS:
            record[table][column] = cipher.encrypt_bytes(value, key)
        else:
            record[table][column] = cipher.encrypt_text(value, key)
    return record


def decrypt_name(cipher: FieldCipher, token: str) -> str:
    return cipher.decrypt_text(token, "person.full_name")


def decrypt_record(cipher: FieldCipher, record: dict) -> dict:
    """Returns {"table.column": plaintext} (bytes for biometrics, hash kept as-is)."""
    out = {}
    for table, columns in record.items():
        for column, token in columns.items():
            if column == "person_id" or token is None:
                continue
            key = f"{table}.{column}"
            if column in HASHED_COLUMNS or column in PLAIN_COLUMNS:
                out[key] = token
            elif column in BLOB_COLUMNS:
                out[key] = cipher.decrypt_bytes(token, key)
            else:
                out[key] = cipher.decrypt_text(token, key)
    return out
