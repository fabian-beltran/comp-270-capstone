"""Secure PII Manager – entry point.

Starts the TLS database service on the loopback interface, connects the GUI
to it over mutual TLS and opens the window.

    python main.py
"""
import logging
import os
import sys
import tkinter as tk
from tkinter import messagebox

import config
import tls_setup
from db_client import SecureDBClient
from db_server import Database, TLSDatabaseServer
from gui import App


def setup_logging() -> None:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    # Create the log file readable only by the current user before logging opens it.
    fd = os.open(str(config.LOG_PATH), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.close(fd)
    logging.basicConfig(filename=str(config.LOG_PATH), level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")


def main() -> int:
    setup_logging()
    log = logging.getLogger("pii.main")
    tls_setup.ensure_certificates()
    database = Database(config.DB_PATH)
    server = TLSDatabaseServer(database)
    server.start()
    client = SecureDBClient(server.host, server.port)
    try:
        client.connect()
    except OSError:
        log.exception("Could not connect to the TLS database service")
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Secure PII Manager", "Could not start the secure database service.")
        return 1
    log.info("GUI connected over %s", client.tls_info().get("version"))
    try:
        App(client).mainloop()
    finally:
        client.close()
        server.stop()
        database.close()
        log.info("Shut down cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(main())
