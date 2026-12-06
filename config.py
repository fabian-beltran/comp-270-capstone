"""Central configuration for the Secure PII Manager.

No secrets live in this file (CERT MSC03-J: never hard-code sensitive
information). Keys are derived from the master password at run time and
certificates are generated on first launch.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
# PII_APP_DATA_DIR lets the tests use a throw-away folder.
DATA_DIR = Path(os.environ.get("PII_APP_DATA_DIR", str(BASE_DIR / "data"))).resolve()
CERT_DIR = DATA_DIR / "certs"
DB_PATH = DATA_DIR / "pii.db"
KEYSTORE_PATH = DATA_DIR / "keystore.json"
LOG_PATH = DATA_DIR / "app.log"

# TLS database service (simulates a remote database server on loopback only)
DB_HOST = "127.0.0.1"
DB_TLS_HOSTNAME = "localhost"      # name the client verifies in the server cert
MAX_MESSAGE_BYTES = 20 * 1024 * 1024

# Session management
SERVER_SESSION_IDLE_SECONDS = 15 * 60   # server-side token expiry
GUI_IDLE_LOCK_SECONDS = 5 * 60          # GUI auto-lock after inactivity
REVEAL_SECONDS = 10                     # how long an unmasked value stays visible
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 60

# Key derivation (scrypt) parameters
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
ACCOUNT_PW_SCRYPT_N = 2 ** 14

# Biometric uploads
MAX_BIOMETRIC_BYTES = 5 * 1024 * 1024
