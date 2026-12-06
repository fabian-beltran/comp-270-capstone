"""Input validation (SEI CERT IDS rules applied in Python).

IDS01-J  Normalize strings before validating them: every value goes through
         unicodedata.normalize("NFKC") first, so look-alike Unicode characters
         cannot slip past the allow-list patterns.
IDS11-J  Perform any string modifications before validation: trimming,
         upper-casing and stripping separators happen *before* the checks,
         never after.
IDS14-J  Do not trust hidden/client-side values: choice fields are re-checked
         against an allow-list and uploaded files are checked by content
         (magic bytes), not by their extension.

All validation is allow-list based (what is permitted), not deny-list based.
Error messages name the field but never echo the value back.
"""
import datetime
import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path

import config


class ValidationError(ValueError):
    pass


def normalize(value: str) -> str:
    """IDS01-J / IDS11-J: normalize and trim before any check is made."""
    value = unicodedata.normalize("NFKC", value or "")
    # Drop control characters (newlines, NUL, etc.) from single-line input.
    value = "".join(ch for ch in value if unicodedata.category(ch)[0] != "C")
    return value.strip()


def normalize_multiline(value: str) -> str:
    value = unicodedata.normalize("NFKC", value or "")
    value = "".join(ch for ch in value
                    if ch in "\n\t" or unicodedata.category(ch)[0] != "C")
    return value.strip()


NAME_RE = re.compile(r"[^\W\d_]+(?:[ '.,-]+[^\W\d_]+)*\.?")
PLACE_RE = re.compile(r"[^\W\d_]+(?:[ '.,-]+[^\W\d_]+)*")
SSN_RE = re.compile(r"(\d{3})(\d{2})(\d{4})")
ALNUM_ID_RE = re.compile(r"[A-Z0-9-]{4,20}")
PASSPORT_RE = re.compile(r"[A-Z0-9]{6,9}")
ADDRESS_RE = re.compile(r"[\w .,#'/-]{5,200}")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}")
USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")
PLATE_RE = re.compile(r"[A-Z0-9 -]{2,10}")
FREE_TEXT_RE = re.compile(r"[\w\s.,;:()'/%+#&-]*")

CREDIT_HISTORY_CHOICES = ("Excellent", "Good", "Fair", "Poor", "No history")


def v_name(v):
    if not (2 <= len(v) <= 100 and NAME_RE.fullmatch(v)):
        raise ValidationError("must be 2-100 letters (spaces, hyphens, apostrophes allowed)")
    return v


def v_place(v):
    if not (2 <= len(v) <= 100 and PLACE_RE.fullmatch(v)):
        raise ValidationError("must be a city/country name (letters, spaces, commas)")
    return v


def v_date_of_birth(v):
    try:
        dob = datetime.date.fromisoformat(v)
    except ValueError:
        raise ValidationError("must be a real date in YYYY-MM-DD format") from None
    today = datetime.date.today()
    if dob > today or (today.year - dob.year) > 130:
        raise ValidationError("must be in the past and within 130 years")
    return dob.isoformat()


def v_ssn(v):
    digits = v.replace("-", "").replace(" ", "")
    m = SSN_RE.fullmatch(digits)
    if not m:
        raise ValidationError("must be 9 digits (###-##-####)")
    area, group, serial = m.groups()
    if area in ("000", "666") or area.startswith("9") or group == "00" or serial == "0000":
        raise ValidationError("is not a valid SSN number range")
    return f"{area}-{group}-{serial}"


def v_drivers_license(v):
    v = v.upper().replace(" ", "")
    if not ALNUM_ID_RE.fullmatch(v):
        raise ValidationError("must be 4-20 letters, digits or hyphens")
    return v


def v_passport(v):
    v = v.upper().replace(" ", "")
    if not PASSPORT_RE.fullmatch(v):
        raise ValidationError("must be 6-9 letters or digits")
    return v


def v_address(v):
    if not ADDRESS_RE.fullmatch(v):
        raise ValidationError("must be 5-200 characters (letters, digits, , . # ' / -)")
    return v


def v_phone(v):
    plus = v.startswith("+")
    digits = re.sub(r"[\s().-]", "", v.lstrip("+"))
    if not digits.isdigit() or not 10 <= len(digits) <= 15:
        raise ValidationError("must contain 10-15 digits")
    return ("+" if plus else "") + digits


def v_email(v):
    v = v.lower()
    if len(v) > 254 or not EMAIL_RE.fullmatch(v):
        raise ValidationError("is not a valid email address")
    return v


def v_bank_account(v):
    v = v.replace(" ", "").replace("-", "")
    if not (v.isdigit() and 4 <= len(v) <= 17):
        raise ValidationError("must be 4-17 digits")
    return v


def luhn_ok(number: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def v_card(v):
    v = v.replace(" ", "").replace("-", "")
    if not (v.isdigit() and 13 <= len(v) <= 19 and luhn_ok(v)):
        raise ValidationError("must be a valid 13-19 digit card number")
    return v


def v_income(v):
    v = v.replace(",", "").replace("$", "")
    try:
        amount = Decimal(v)
    except InvalidOperation:
        raise ValidationError("must be a number") from None
    if not amount.is_finite() or amount < 0 or amount > Decimal("1000000000"):
        raise ValidationError("must be between 0 and 1,000,000,000")
    return str(amount.quantize(Decimal("0.01")))


def v_credit_history(v):
    if v not in CREDIT_HISTORY_CHOICES:          # IDS14-J: re-check the allow-list
        raise ValidationError("must be one of the listed options")
    return v


def v_record_number(v):
    v = v.upper().replace(" ", "")
    if not ALNUM_ID_RE.fullmatch(v):
        raise ValidationError("must be 4-20 letters, digits or hyphens")
    return v


def v_free_text(v):
    if len(v) > 500 or not FREE_TEXT_RE.fullmatch(v):
        raise ValidationError("must be up to 500 characters of plain text")
    return v


def v_username(v):
    if not USERNAME_RE.fullmatch(v):
        raise ValidationError("must be 3-32 letters, digits, '.', '_' or '-'")
    return v


def password_problems(pw: str) -> list:
    problems = []
    if len(pw) < 12:
        problems.append("at least 12 characters")
    if not re.search(r"[a-z]", pw):
        problems.append("a lowercase letter")
    if not re.search(r"[A-Z]", pw):
        problems.append("an uppercase letter")
    if not re.search(r"\d", pw):
        problems.append("a digit")
    if not re.search(r"[^A-Za-z0-9]", pw):
        problems.append("a symbol")
    if len(pw) > 128:
        problems.append("no more than 128 characters")
    return problems


def v_password(v):
    problems = password_problems(v)
    if problems:
        raise ValidationError("needs " + ", ".join(problems))
    return v


def v_ip(v):
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise ValidationError("must be a valid IPv4 or IPv6 address") from None


def v_plate(v):
    v = v.upper()
    if not PLATE_RE.fullmatch(v):
        raise ValidationError("must be 2-10 letters, digits, spaces or hyphens")
    return v


# File content signatures (IDS14-J: trust content, not the file extension)
IMAGE_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "png",
    b"\xff\xd8\xff": "jpeg",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
    b"BM": "bmp",
}


def detect_image_type(data: bytes):
    for signature, kind in IMAGE_SIGNATURES.items():
        if data.startswith(signature):
            return kind
    return None


def read_biometric_file(path_text: str) -> bytes:
    path = Path(path_text).resolve()
    if not path.is_file():
        raise ValidationError("file was not found")
    if path.stat().st_size > config.MAX_BIOMETRIC_BYTES:
        raise ValidationError("file is larger than 5 MB")
    data = path.read_bytes()
    if detect_image_type(data) is None:
        raise ValidationError("must be a PNG, JPEG, GIF or BMP image")
    return data


@dataclass
class FieldSpec:
    table: str
    column: str
    label: str
    hint: str = ""
    kind: str = "entry"          # entry | choice | text | file | password
    masked: bool = False         # hide while typing / mask when displayed
    required: bool = False
    validator: object = None
    choices: tuple = field(default_factory=tuple)

    @property
    def key(self) -> str:
        return f"{self.table}.{self.column}"


FIELD_SPECS = [
    # person
    FieldSpec("person", "full_name", "Full name", "e.g. Jane Q. Doe", required=True, validator=v_name),
    FieldSpec("person", "date_of_birth", "Date of birth", "YYYY-MM-DD", required=True, validator=v_date_of_birth),
    FieldSpec("person", "birthplace", "Birthplace", "City, Country", validator=v_place),
    FieldSpec("person", "ssn", "SSN", "###-##-####", masked=True, validator=v_ssn),
    FieldSpec("person", "drivers_license", "Driver's license", "4-20 chars", masked=True, validator=v_drivers_license),
    FieldSpec("person", "passport_number", "Passport number", "6-9 chars", masked=True, validator=v_passport),
    # contact_info
    FieldSpec("contact_info", "home_address", "Home address", "Street, City, State ZIP", validator=v_address),
    FieldSpec("contact_info", "phone", "Phone", "+1 555 123 4567", validator=v_phone),
    FieldSpec("contact_info", "email", "Email", "name@example.com", validator=v_email),
    # financial_info
    FieldSpec("financial_info", "bank_account_number", "Bank account #", "4-17 digits", masked=True, validator=v_bank_account),
    FieldSpec("financial_info", "card_number", "Card number", "13-19 digits", masked=True, validator=v_card),
    FieldSpec("financial_info", "income", "Annual income", "e.g. 55000", validator=v_income),
    FieldSpec("financial_info", "credit_history", "Credit history", "choose one", kind="choice",
              validator=v_credit_history, choices=CREDIT_HISTORY_CHOICES),
    # health_info
    FieldSpec("health_info", "medical_record_number", "Medical record #", "4-20 chars", masked=True, validator=v_record_number),
    FieldSpec("health_info", "health_plan_number", "Health plan #", "4-20 chars", masked=True, validator=v_record_number),
    FieldSpec("health_info", "diagnosis", "Diagnosis", "plain text, 500 max", kind="text", validator=v_free_text),
    FieldSpec("health_info", "genetic_info", "Genetic info", "plain text, 500 max", kind="text", validator=v_free_text),
    # biometric_info
    FieldSpec("biometric_info", "fingerprint", "Fingerprint image", "PNG/JPEG/GIF/BMP, 5 MB max", kind="file"),
    FieldSpec("biometric_info", "face_image", "Face image", "PNG/JPEG/GIF/BMP, 5 MB max", kind="file"),
    FieldSpec("biometric_info", "signature", "Signature image", "PNG/JPEG/GIF/BMP, 5 MB max", kind="file"),
    # account_info
    FieldSpec("account_info", "username", "Username", "3-32 chars", validator=v_username),
    FieldSpec("account_info", "password", "Password", "12+ chars, mixed case, digit, symbol",
              kind="password", masked=True, validator=v_password),
    FieldSpec("account_info", "ip_address", "IP address", "IPv4 or IPv6", validator=v_ip),
    FieldSpec("account_info", "license_plate", "License plate", "2-10 chars", validator=v_plate),
]

TABLE_TITLES = {
    "person": "Personal",
    "contact_info": "Contact",
    "financial_info": "Financial",
    "health_info": "Health",
    "biometric_info": "Biometric",
    "account_info": "Account",
}

SPEC_BY_KEY = {spec.key: spec for spec in FIELD_SPECS}


def validate_text_field(spec: FieldSpec, raw: str):
    """Returns the cleaned value, or None if the optional field is empty."""
    value = normalize_multiline(raw) if spec.kind == "text" else normalize(raw)
    if spec.kind == "password":
        value = unicodedata.normalize("NFKC", raw or "")   # keep spaces in passwords
    if not value:
        if spec.required:
            raise ValidationError("is required")
        return None
    return spec.validator(value)


# ---- display masking -------------------------------------------------------

def mask_value(column: str, value: str) -> str:
    if not value:
        return ""
    if column == "ssn":
        return "***-**-" + value[-4:]
    if column in ("card_number", "bank_account_number"):
        return "•••• " + value[-4:]
    if column == "email":
        local, _, domain = value.partition("@")
        return local[:1] + "•••@" + domain
    if column == "phone":
        return "•••••" + value[-4:]
    if column == "date_of_birth":
        return "••••-••-" + value[-2:]
    if column == "full_name":
        return value
    if len(value) <= 4:
        return "•" * len(value)
    return value[:1] + "•" * min(8, len(value) - 3) + value[-2:]
