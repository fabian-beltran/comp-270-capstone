"""Tkinter GUI for the Secure PII Manager.

Secure-input features
* Masked entry for sensitive fields (show="•"), with a Show toggle that
  re-hides automatically after a few seconds; copy/cut blocked on them.
* Validation with normalisation before checks (validation.py).
* Stored records are shown masked (***-**-6789); each reveal is decrypted on
  demand, re-masked after 10 s and written to the audit log.
* In-session data (loaded records, chosen biometric files) is kept encrypted
  in a SessionVault under a key that is thrown away at logout.
* Auto-lock after inactivity; master-password lockout after repeated failures.
"""
import base64
import logging
import math
import secrets
import struct
import time
import tkinter as tk
import zlib
from tkinter import filedialog, messagebox, ttk

from cryptography.exceptions import InvalidTag

import config
import validation as v
from crypto_utils import AuthenticationError, FieldCipher, KeyStore, SessionVault
from db_client import DBError, SessionExpired
from records import decrypt_name, decrypt_record, encrypt_record

log = logging.getLogger("pii.gui")

PARTIAL_MASK_COLUMNS = {"date_of_birth", "email", "phone"}
HIDDEN_TEXT_COLUMNS = {"diagnosis", "genetic_info"}
MUTED = "#6b7280"
ERROR = "#b91c1c"
OK = "#047857"


def make_sample_png(width=160, height=48) -> bytes:
    """Builds a small PNG (a fake 'signature' stroke) for demo data."""
    rows = []
    for y in range(height):
        row = bytearray([0])
        for x in range(width):
            wave = int(height / 2 + (height / 3) * math.sin(x / 12.0))
            ink = abs(y - wave) <= 1
            row += bytes((20, 20, 60) if ink else (250, 250, 250))
        rows.append(bytes(row))

    def chunk(tag, data):
        body = tag + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


# --------------------------------------------------------------------------- widgets

class SecureEntry(ttk.Frame):
    """Entry that masks its contents, with a timed Show toggle."""

    def __init__(self, master, masked: bool, width=36):
        super().__init__(master)
        self.masked = masked
        self.var = tk.StringVar()
        self.entry = ttk.Entry(self, textvariable=self.var, width=width,
                               show="•" if masked else "")
        self.entry.pack(side="left", fill="x", expand=True)
        self._hide_job = None
        self.show_var = tk.BooleanVar(value=False)
        if masked:
            ttk.Checkbutton(self, text="Show", variable=self.show_var,
                            command=self._toggle).pack(side="left", padx=(6, 0))
            # Block copying/cutting sensitive values to the clipboard.
            for sequence in ("<<Copy>>", "<<Cut>>"):
                self.entry.bind(sequence, lambda _e: "break")

    def _toggle(self):
        if self.show_var.get():
            self.entry.configure(show="")
            self._hide_job = self.after(config.REVEAL_SECONDS * 1000, self._rehide)
        else:
            self._rehide()

    def _rehide(self):
        if self._hide_job is not None:
            self.after_cancel(self._hide_job)
            self._hide_job = None
        self.show_var.set(False)
        if self.masked:
            self.entry.configure(show="•")

    def get(self) -> str:
        return self.var.get()

    def set(self, value: str) -> None:
        self.var.set(value)

    def clear(self) -> None:
        self.var.set("")
        self._rehide()

    def focus(self):
        self.entry.focus_set()


class TextField(ttk.Frame):
    def __init__(self, master, width=36):
        super().__init__(master)
        self.text = tk.Text(self, width=width, height=3, wrap="word",
                            relief="solid", borderwidth=1, font=("Segoe UI", 10))
        self.text.pack(fill="x", expand=True)

    def get(self) -> str:
        return self.text.get("1.0", "end-1c")

    def set(self, value: str) -> None:
        self.clear()
        self.text.insert("1.0", value)

    def clear(self) -> None:
        self.text.delete("1.0", "end")


class ChoiceField(ttk.Combobox):
    def __init__(self, master, choices):
        super().__init__(master, values=("",) + tuple(choices), state="readonly", width=34)

    def clear(self) -> None:
        self.set("")


class FileField(ttk.Frame):
    """Picks an image, validates it by content and keeps it encrypted in the vault."""

    def __init__(self, master, app, key):
        super().__init__(master)
        self.app, self.key = app, key
        self.status = ttk.Label(self, text="No file selected", foreground=MUTED, width=34)
        self.status.pack(side="left")
        ttk.Button(self, text="Browse…", command=self.browse).pack(side="left", padx=4)
        ttk.Button(self, text="Remove", command=self.clear).pack(side="left")

    @property
    def vault_key(self) -> str:
        return "form." + self.key

    def browse(self):
        path = filedialog.askopenfilename(
            title="Choose image",
            filetypes=[("Images", "*.png *.jpg *.jpeg *.gif *.bmp"), ("All files", "*.*")])
        if not path:
            return
        try:
            data = v.read_biometric_file(path)
        except v.ValidationError as exc:
            messagebox.showerror("Invalid file", f"This file {exc}.")
            return
        except OSError:
            messagebox.showerror("Invalid file", "The file could not be read.")
            return
        self.set_bytes(data)

    def set_bytes(self, data: bytes):
        self.app.vault.put(self.vault_key, data)
        kind = (v.detect_image_type(data) or "?").upper()
        self.status.configure(text=f"{kind} image, {len(data) / 1024:.1f} KB (encrypted in session)",
                              foreground=OK)

    def get_bytes(self):
        if self.app.vault.has(self.vault_key):
            return self.app.vault.get_bytes(self.vault_key)
        return None

    def clear(self):
        self.app.vault.discard(self.vault_key)
        self.status.configure(text="No file selected", foreground=MUTED)


# --------------------------------------------------------------------------- screens

class LoginFrame(ttk.Frame):
    def __init__(self, app):
        super().__init__(app, padding=40)
        self.app = app
        self.keystore = KeyStore()
        self.first_run = not self.keystore.exists()

        box = ttk.Frame(self, padding=30, style="Card.TFrame")
        box.place(relx=0.5, rely=0.45, anchor="center")
        ttk.Label(box, text="🔒 Secure PII Manager", style="Title.TLabel").grid(
            row=0, column=0, columnspan=2, pady=(0, 6))
        subtitle = ("Create a master password. It protects the encryption key for all records."
                    if self.first_run else "Enter the master password to unlock the database.")
        ttk.Label(box, text=subtitle, foreground=MUTED, wraplength=380).grid(
            row=1, column=0, columnspan=2, pady=(0, 16))

        ttk.Label(box, text="Master password").grid(row=2, column=0, sticky="w")
        self.pw = SecureEntry(box, masked=True, width=30)
        self.pw.grid(row=2, column=1, sticky="ew", pady=4)
        row = 3
        if self.first_run:
            ttk.Label(box, text="Confirm password").grid(row=row, column=0, sticky="w")
            self.confirm = SecureEntry(box, masked=True, width=30)
            self.confirm.grid(row=row, column=1, sticky="ew", pady=4)
            row += 1
            self.strength = ttk.Label(box, text="", foreground=MUTED, wraplength=380)
            self.strength.grid(row=row, column=0, columnspan=2, sticky="w")
            self.pw.var.trace_add("write", self._update_strength)
            row += 1
        self.message = ttk.Label(box, text="", foreground=ERROR, wraplength=380)
        self.message.grid(row=row, column=0, columnspan=2, pady=(8, 0))
        row += 1
        self.button = ttk.Button(box, text="Create & unlock" if self.first_run else "Unlock",
                                 style="Accent.TButton", command=self.submit)
        self.button.grid(row=row, column=0, columnspan=2, pady=(12, 0), sticky="ew")
        self.app.bind("<Return>", lambda _e: self.submit())
        self.after(100, self.pw.focus)
        self._failures = 0

    def _update_strength(self, *_):
        problems = v.password_problems(self.pw.get())
        if problems:
            self.strength.configure(text="Needs " + ", ".join(problems), foreground=MUTED)
        else:
            self.strength.configure(text="✓ Meets the password policy", foreground=OK)

    def submit(self):
        if str(self.button.cget("state")) == "disabled":
            return
        password = self.pw.get()
        try:
            if self.first_run:
                problems = v.password_problems(password)
                if problems:
                    self.message.configure(text="Password needs " + ", ".join(problems) + ".")
                    return
                if password != self.confirm.get():
                    self.message.configure(text="Passwords do not match.")
                    return
                key = self.keystore.create(password)
            else:
                key = self.keystore.unlock(password)
        except AuthenticationError:
            self._failures += 1
            log.warning("Failed unlock attempt %s", self._failures)
            self.pw.clear()
            if self._failures >= config.MAX_LOGIN_ATTEMPTS:
                self._lockout(config.LOCKOUT_SECONDS)
            else:
                left = config.MAX_LOGIN_ATTEMPTS - self._failures
                self.message.configure(text=f"Incorrect password. {left} attempt(s) left.")
            return
        finally:
            password = None  # drop the reference as soon as possible
        self.pw.clear()
        if self.first_run:
            self.confirm.clear()
        self.app.bind("<Return>", lambda _e: None)
        self.app.start_session(key)

    def _lockout(self, seconds):
        self.button.configure(state="disabled")
        if seconds <= 0:
            self._failures = 0
            self.button.configure(state="normal")
            self.message.configure(text="You can try again.")
            return
        self.message.configure(text=f"Too many failed attempts. Try again in {seconds} s.")
        self.after(1000, self._lockout, seconds - 1)


class NewRecordTab(ttk.Frame):
    def __init__(self, master, app):
        super().__init__(master, padding=12)
        self.app = app
        self.widgets = {}
        ttk.Label(self, text="New person record", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(self, text="Fields marked * are required. Sensitive fields are masked while you type. "
                             "Everything is validated, then encrypted with AES-256-GCM before it "
                             "is sent to the database over TLS.",
                  foreground=MUTED, wraplength=820).pack(anchor="w", pady=(2, 10))

        self.sections = ttk.Notebook(self)
        self.sections.pack(fill="both", expand=True)
        self.tab_index = {}
        for index, (table, title) in enumerate(v.TABLE_TITLES.items()):
            frame = ttk.Frame(self.sections, padding=14)
            self.sections.add(frame, text=f"  {title}  ")
            self.tab_index[table] = index
            frame.columnconfigure(1, weight=1)
            row = 0
            for spec in (s for s in v.FIELD_SPECS if s.table == table):
                label = spec.label + (" *" if spec.required else "")
                if spec.masked:
                    label = "🔒 " + label
                ttk.Label(frame, text=label).grid(row=row, column=0, sticky="nw", padx=(0, 12), pady=6)
                widget = self._make_widget(frame, spec)
                widget.grid(row=row, column=1, sticky="ew", pady=6)
                ttk.Label(frame, text=spec.hint, foreground=MUTED).grid(
                    row=row, column=2, sticky="nw", padx=(12, 0), pady=6)
                self.widgets[spec.key] = widget
                row += 1

        buttons = ttk.Frame(self)
        buttons.pack(fill="x", pady=(12, 0))
        ttk.Button(buttons, text="Fill sample (fake) data", command=self.fill_sample).pack(side="left")
        ttk.Button(buttons, text="Clear form", command=self.clear).pack(side="left", padx=8)
        ttk.Button(buttons, text="Validate, encrypt & save", style="Accent.TButton",
                   command=self.save).pack(side="right")

    def _make_widget(self, parent, spec):
        if spec.kind == "choice":
            return ChoiceField(parent, spec.choices)
        if spec.kind == "text":
            return TextField(parent)
        if spec.kind == "file":
            return FileField(parent, self.app, spec.key)
        return SecureEntry(parent, masked=spec.masked)

    def clear(self):
        for widget in self.widgets.values():
            widget.clear()
        self.app.vault.discard_prefix("form.")

    def fill_sample(self):
        sample_password = "Demo-" + secrets.token_urlsafe(9) + "-Aa9!"
        sample = {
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
            "account_info.password": sample_password,
            "account_info.ip_address": "192.168.1.25",
            "account_info.license_plate": "ABC-1234",
        }
        for key, value in sample.items():
            self.widgets[key].set(value)
        self.widgets["biometric_info.signature"].set_bytes(make_sample_png())

    def save(self):
        values, errors, first_bad = {}, [], None
        for spec in v.FIELD_SPECS:
            widget = self.widgets[spec.key]
            try:
                if spec.kind == "file":
                    values[spec.key] = widget.get_bytes()
                else:
                    values[spec.key] = v.validate_text_field(spec, widget.get())
            except v.ValidationError as exc:
                errors.append(f"• {v.TABLE_TITLES[spec.table]} › {spec.label} {exc}")
                if first_bad is None:
                    first_bad = spec.table
        if errors:
            self.sections.select(self.tab_index[first_bad])
            messagebox.showerror("Please fix these fields", "\n".join(errors))
            return

        record = encrypt_record(self.app.cipher, values)
        values.clear()
        ok, person_id = self.app.call(self.app.client.create_person, record)
        if not ok:
            return
        self.clear()
        self.sections.select(0)
        messagebox.showinfo("Saved", f"Record #{person_id} saved.\n\nEvery field was encrypted "
                                     "(AES-256-GCM) before it was sent over TLS. The account "
                                     "password was stored as a one-way scrypt hash.")
        self.app.records_tab.refresh()


class RecordsTab(ttk.Frame):
    def __init__(self, master, app):
        super().__init__(master, padding=12)
        self.app = app
        self.current_pid = None
        self._remask_jobs = {}

        left = ttk.Frame(self)
        left.pack(side="left", fill="y")
        ttk.Label(left, text="Stored records", style="Heading.TLabel").pack(anchor="w")
        self.people = ttk.Treeview(left, columns=("id", "name"), show="headings",
                                   height=20, selectmode="browse")
        self.people.heading("id", text="ID")
        self.people.heading("name", text="Name")
        self.people.column("id", width=50, anchor="center")
        self.people.column("name", width=190)
        self.people.pack(fill="y", expand=True, pady=6)
        self.people.bind("<<TreeviewSelect>>", self._on_select_person)
        ttk.Button(left, text="Refresh", command=self.refresh).pack(fill="x")

        right = ttk.Frame(self)
        right.pack(side="left", fill="both", expand=True, padx=(16, 0))
        ttk.Label(right, text="Record details (masked)", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(right, text="Select a field and click Reveal (or double-click) to decrypt it "
                              f"for {config.REVEAL_SECONDS} seconds. Every reveal is audited.",
                  foreground=MUTED).pack(anchor="w")
        self.detail = ttk.Treeview(right, columns=("value",), show="tree headings", selectmode="browse")
        self.detail.heading("#0", text="Field")
        self.detail.heading("value", text="Value")
        self.detail.column("#0", width=230)
        self.detail.column("value", width=430)
        self.detail.pack(fill="both", expand=True, pady=6)
        self.detail.bind("<Double-1>", lambda _e: self.reveal())
        buttons = ttk.Frame(right)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Reveal selected field", command=self.reveal).pack(side="left")
        ttk.Button(buttons, text="Delete record", command=self.delete).pack(side="right")

    def refresh(self):
        ok, people = self.app.call(self.app.client.list_people)
        if not ok:
            return
        self.people.delete(*self.people.get_children())
        for person in people:
            try:
                name = decrypt_name(self.app.cipher, person["full_name"])
            except (InvalidTag, ValueError):
                name = "⚠ integrity check failed"
            self.people.insert("", "end", iid=str(person["person_id"]),
                               values=(person["person_id"], name))
        self._clear_detail()

    def _clear_detail(self):
        for job in self._remask_jobs.values():
            self.after_cancel(job)
        self._remask_jobs.clear()
        self.detail.delete(*self.detail.get_children())
        self.app.vault.discard_prefix("rec.")
        self.current_pid = None

    @staticmethod
    def _display(spec, value):
        if spec.kind == "file":
            kind = (v.detect_image_type(value) or "unknown").upper()
            return f"[encrypted {kind} image, {len(value) / 1024:.1f} KB] – Reveal to view"
        if spec.kind == "password":
            return "[scrypt hash – cannot be revealed]"
        if spec.column in HIDDEN_TEXT_COLUMNS:
            return "[hidden – Reveal to view]"
        if spec.masked or spec.column in PARTIAL_MASK_COLUMNS:
            return v.mask_value(spec.column, value)
        return value

    def _on_select_person(self, _event=None):
        selection = self.people.selection()
        if not selection:
            return
        person_id = int(selection[0])
        self._clear_detail()
        ok, record = self.app.call(self.app.client.get_person, person_id)
        if not ok:
            return
        try:
            plain = decrypt_record(self.app.cipher, record)
        except (InvalidTag, ValueError):
            messagebox.showerror("Integrity error", "This record failed its integrity check "
                                                    "(it may have been tampered with).")
            return
        record.clear()
        self.current_pid = person_id
        for table, title in v.TABLE_TITLES.items():
            parent = self.detail.insert("", "end", iid="tbl:" + table, text=title, open=True)
            for spec in (s for s in v.FIELD_SPECS if s.table == table):
                value = plain.pop(spec.key, None)
                if value is None:
                    shown = "—"
                else:
                    self.app.vault.put("rec." + spec.key, value)   # keep encrypted in memory
                    shown = self._display(spec, value)
                self.detail.insert(parent, "end", iid=spec.key, text=spec.label, values=(shown,))
        plain.clear()

    def reveal(self):
        selection = self.detail.selection()
        if not selection or selection[0] not in v.SPEC_BY_KEY or self.current_pid is None:
            messagebox.showinfo("Reveal", "Select a field first.")
            return
        key = selection[0]
        spec = v.SPEC_BY_KEY[key]
        vault_key = "rec." + key
        if not self.app.vault.has(vault_key):
            messagebox.showinfo("Reveal", "This field is empty.")
            return
        if spec.kind == "password":
            messagebox.showinfo("Reveal", "Passwords are stored as one-way scrypt hashes and "
                                          "cannot be revealed by anyone.")
            return
        if spec.kind == "file":
            self._view_image(spec, self.app.vault.get_bytes(vault_key))
            return
        ok, _ = self.app.call(self.app.client.log_event, spec.table, "REVEAL", self.current_pid)
        if not ok:
            return
        self.detail.set(key, "value", self.app.vault.get_text(vault_key))
        if key in self._remask_jobs:
            self.after_cancel(self._remask_jobs[key])
        self._remask_jobs[key] = self.after(config.REVEAL_SECONDS * 1000, self._remask, spec)

    def _remask(self, spec):
        self._remask_jobs.pop(spec.key, None)
        vault_key = "rec." + spec.key
        if self.detail.exists(spec.key) and self.app.vault.has(vault_key):
            value = (self.app.vault.get_text(vault_key))
            self.detail.set(spec.key, "value", self._display(spec, value))

    def _view_image(self, spec, data):
        kind = v.detect_image_type(data)
        if kind not in ("png", "gif"):
            messagebox.showinfo("Biometric", f"Preview is available for PNG and GIF images. "
                                             f"This {str(kind).upper()} image is stored encrypted.")
            return
        ok, _ = self.app.call(self.app.client.log_event, spec.table, "VIEW_BIOMETRIC",
                              self.current_pid)
        if not ok:
            return
        window = tk.Toplevel(self)
        window.title(f"{spec.label} – closes in {config.REVEAL_SECONDS * 2} s")
        window.transient(self.app)
        image = tk.PhotoImage(data=base64.b64encode(data).decode("ascii"))
        factor = max(1, math.ceil(max(image.width(), image.height()) / 420))
        if factor > 1:
            image = image.subsample(factor)
        label = ttk.Label(window, image=image, padding=12)
        label.image = image          # keep a reference so Tk does not discard it
        label.pack()
        window.after(config.REVEAL_SECONDS * 2000, window.destroy)

    def delete(self):
        if self.current_pid is None:
            messagebox.showinfo("Delete", "Select a record first.")
            return
        if not messagebox.askyesno("Delete record",
                                   f"Permanently delete record #{self.current_pid} "
                                   "and all of its linked data?"):
            return
        ok, _ = self.app.call(self.app.client.delete_person, self.current_pid)
        if ok:
            self.refresh()


class AuditTab(ttk.Frame):
    def __init__(self, master, app):
        super().__init__(master, padding=12)
        self.app = app
        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Audit log", style="Heading.TLabel").pack(side="left")
        ttk.Button(top, text="Refresh", command=self.refresh).pack(side="right")
        ttk.Label(self, text="Every insert, view, reveal and delete is recorded. "
                             "The log never contains personal data.",
                  foreground=MUTED).pack(anchor="w", pady=(2, 6))
        columns = ("log_id", "table_name", "action", "record_id", "changed_at")
        self.tree = ttk.Treeview(self, columns=columns, show="headings")
        for col, width in zip(columns, (70, 160, 140, 90, 240)):
            self.tree.heading(col, text=col)
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True)

    def refresh(self):
        ok, entries = self.app.call(self.app.client.audit_log)
        if not ok:
            return
        self.tree.delete(*self.tree.get_children())
        for e in entries:
            self.tree.insert("", "end", values=(e["log_id"], e["table_name"], e["action"],
                                                e["record_id"], e["changed_at"]))


class SecurityTab(ttk.Frame):
    def __init__(self, master, app):
        super().__init__(master, padding=12)
        self.app = app
        ttk.Label(self, text="Security controls in use", style="Heading.TLabel").pack(anchor="w")
        self.text = tk.Text(self, wrap="word", relief="flat", font=("Consolas", 10),
                            background="#f8fafc", padx=12, pady=10)
        self.text.pack(fill="both", expand=True, pady=6)

    def refresh(self):
        tls = self.app.client.tls_info()
        lines = [
            "TRANSPORT (TLS) – Python ssl API",
            f"  Protocol ............ {tls.get('version', 'n/a')}",
            f"  Cipher suite ........ {tls.get('cipher', 'n/a')} ({tls.get('bits', '?')}-bit)",
            f"  Server certificate .. {tls.get('server_subject', 'n/a')}",
            f"  Valid until ......... {tls.get('server_not_after', 'n/a')}",
            "  Mutual TLS .......... client certificate required by the server",
            "  Minimum version ..... TLS 1.2 (host name and CA verified)",
            "",
            "SESSION MANAGEMENT",
            "  Session token ....... secrets.token_urlsafe(32), stored server-side as SHA-256",
            f"  Server idle expiry .. {config.SERVER_SESSION_IDLE_SECONDS // 60} min",
            f"  GUI auto-lock ....... {config.GUI_IDLE_LOCK_SECONDS // 60} min of inactivity",
            f"  Login lockout ....... {config.MAX_LOGIN_ATTEMPTS} failures -> {config.LOCKOUT_SECONDS} s",
            "",
            "ENCRYPTION – cryptography library",
            "  Data at rest ........ AES-256-GCM per field, column name bound as AAD",
            "  Key management ...... random 256-bit data key wrapped by scrypt(master password)",
            f"                        scrypt N={config.SCRYPT_N}, r={config.SCRYPT_R}, p={config.SCRYPT_P}",
            "  In-session data ..... SessionVault: AES-256-GCM with a per-login key, wiped at logout",
            "  Account passwords ... scrypt hash + random salt (one-way)",
            "  Server check ........ database service rejects any non-ciphertext PII value",
            "",
            "SEI CERT RULES APPLIED (Input Validation & Data Sanitization)",
            "  IDS00-J  Prevent SQL injection – constant SQL with ? parameters only",
            "  IDS01-J  Normalize strings before validating – NFKC normalisation first",
            "  IDS03-J  Do not log unsanitized user input – CR/LF stripped, no PII logged",
            "  IDS06-J  Exclude user input from format strings – logging uses %s args",
            "  IDS11-J  Modify strings before validation – trim/upper/strip, then check",
            "  IDS14-J  Do not trust client-side values – server re-validates everything",
        ]
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", "\n".join(lines))
        self.text.configure(state="disabled")


class MainFrame(ttk.Frame):
    def __init__(self, app):
        super().__init__(app)
        self.app = app
        header = ttk.Frame(self, padding=(12, 8))
        header.pack(fill="x")
        ttk.Label(header, text="🔒 Secure PII Manager", style="Title.TLabel").pack(side="left")
        ttk.Button(header, text="Lock now", command=lambda: app.lock("Locked.")).pack(side="right")

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=8)
        self.new_tab = NewRecordTab(self.tabs, app)
        app.records_tab = self.records_tab = RecordsTab(self.tabs, app)
        self.audit_tab = AuditTab(self.tabs, app)
        self.security_tab = SecurityTab(self.tabs, app)
        self.tabs.add(self.new_tab, text="  New record  ")
        self.tabs.add(self.records_tab, text="  Records  ")
        self.tabs.add(self.audit_tab, text="  Audit log  ")
        self.tabs.add(self.security_tab, text="  Security  ")
        self.tabs.bind("<<NotebookTabChanged>>", self._on_tab)

        self.status = ttk.Label(self, text="", anchor="w", padding=(12, 4), style="Status.TLabel")
        self.status.pack(fill="x", side="bottom")

    def _on_tab(self, _event=None):
        current = self.tabs.nametowidget(self.tabs.select())
        if current is self.audit_tab:
            self.audit_tab.refresh()
        elif current is self.security_tab:
            self.security_tab.refresh()
        elif current is self.records_tab:
            self.records_tab.refresh()


# --------------------------------------------------------------------------- application

class App(tk.Tk):
    def __init__(self, client):
        super().__init__()
        self.client = client
        self.cipher = None
        self.vault = SessionVault()
        self.records_tab = None
        self.screen = None
        self._last_activity = time.monotonic()
        self.title("Secure PII Manager")
        self.geometry("1040x720")
        self.minsize(900, 620)
        self._style()
        for sequence in ("<Key>", "<Button>", "<Motion>"):
            self.bind_all(sequence, self._touch, add="+")
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.show_login()
        self.after(1000, self._tick)

    def _style(self):
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 16, "bold"))
        style.configure("Heading.TLabel", font=("Segoe UI", 12, "bold"))
        style.configure("Status.TLabel", background="#e2e8f0")
        style.configure("Card.TFrame", relief="solid", borderwidth=1)
        style.configure("Accent.TButton", foreground="white", background="#1d4ed8")
        style.map("Accent.TButton", background=[("active", "#1e40af"), ("disabled", "#94a3b8")])

    def _swap(self, frame):
        if self.screen is not None:
            self.screen.destroy()
        self.screen = frame
        frame.pack(fill="both", expand=True)

    def _touch(self, _event=None):
        self._last_activity = time.monotonic()

    # -- session lifecycle --
    def show_login(self):
        self._swap(LoginFrame(self))

    def start_session(self, data_key: bytes):
        try:
            self.client.open_session()
        except (DBError, OSError):
            log.exception("Could not open a database session")
            messagebox.showerror("Database", "Could not open a secure database session.")
            return
        self.cipher = FieldCipher(data_key)
        self.vault = SessionVault()
        self._touch()
        self._swap(MainFrame(self))

    def lock(self, reason: str = ""):
        if self.cipher is None:
            return
        self.vault.clear()
        self.cipher = None
        self.records_tab = None
        try:
            self.client.close_session()
        except (DBError, OSError):
            log.warning("Session close failed during lock")
        try:
            self.clipboard_clear()
        except tk.TclError:
            log.debug("Clipboard not available")
        self.show_login()
        if reason:
            messagebox.showinfo("Locked", reason)

    def _tick(self):
        if self.cipher is not None and isinstance(self.screen, MainFrame):
            idle = time.monotonic() - self._last_activity
            remaining = int(config.GUI_IDLE_LOCK_SECONDS - idle)
            if remaining <= 0:
                self.lock(f"Locked after {config.GUI_IDLE_LOCK_SECONDS // 60} minutes of inactivity.")
            else:
                tls = self.client.tls_info()
                self.screen.status.configure(
                    text=f"🔒 {tls.get('version', '?')} · {tls.get('cipher', '?')} · "
                         f"mutual TLS · session active · auto-lock in "
                         f"{remaining // 60}:{remaining % 60:02d}")
        self.after(1000, self._tick)

    def call(self, function, *args):
        """Runs a database call; returns (ok, result) and handles errors safely."""
        try:
            return True, function(*args)
        except SessionExpired:
            self.lock("Your database session expired. Please unlock again.")
        except DBError as exc:
            messagebox.showerror("Database", str(exc))
        except (OSError, ValueError):
            log.exception("Database call failed")
            messagebox.showerror("Database", "The secure database service could not be reached.")
        return False, None

    def on_close(self):
        if self.cipher is not None:
            self.vault.clear()
            self.cipher = None
            try:
                self.client.close_session()
            except (DBError, OSError):
                log.warning("Session close failed on exit")
        self.destroy()
