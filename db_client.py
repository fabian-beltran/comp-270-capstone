"""TLS client the GUI uses to reach the database service.

* Verifies the server certificate against the private CA and checks the
  host name (ssl.create_default_context does both).
* Presents its own client certificate (mutual TLS).
* Refuses anything older than TLS 1.2.
* Holds a session token and raises SessionExpired when the server drops it.
"""
import logging
import socket
import ssl
import threading

import config
import tls_setup
from db_server import recv_message, send_message

log = logging.getLogger("pii.client")


class DBError(Exception):
    pass


class SessionExpired(DBError):
    pass


class SecureDBClient:
    def __init__(self, host: str, port: int):
        self.host, self.port = host, port
        self.context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH,
                                                  cafile=str(tls_setup.CA_CERT))
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(str(tls_setup.CLIENT_CERT), str(tls_setup.CLIENT_KEY))
        self._sock = None
        self._token = None
        self._lock = threading.Lock()

    # -- connection --
    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), timeout=15)
        self._sock = self.context.wrap_socket(raw, server_hostname=config.DB_TLS_HOSTNAME)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self.close_session()
            except (DBError, OSError):
                log.warning("Session close failed while disconnecting")
            self._sock.close()
            self._sock = None

    def tls_info(self) -> dict:
        if self._sock is None:
            return {}
        cipher_name, protocol, bits = self._sock.cipher()
        cert = self._sock.getpeercert() or {}
        subject = ", ".join(f"{k}={v}" for part in cert.get("subject", ()) for k, v in part)
        return {"version": self._sock.version(), "cipher": cipher_name, "bits": bits,
                "server_subject": subject, "server_not_after": cert.get("notAfter", "")}

    # -- requests --
    def _request(self, action: str, **payload) -> dict:
        if self._sock is None:
            raise DBError("Not connected")
        message = {"action": action, **payload}
        if self._token is not None:
            message["token"] = self._token
        with self._lock:
            send_message(self._sock, message)
            response = recv_message(self._sock)
        if response is None:
            raise DBError("Connection closed by server")
        if not response.get("ok"):
            if response.get("code") == "SESSION_EXPIRED":
                self._token = None
                raise SessionExpired(response.get("error", "Session expired"))
            raise DBError(response.get("error", "Request failed"))
        return response

    def open_session(self) -> int:
        response = self._request("open_session")
        self._token = response["token"]
        return response["idle_timeout"]

    def close_session(self) -> None:
        if self._token is not None:
            self._request("close_session")
            self._token = None

    @property
    def has_session(self) -> bool:
        return self._token is not None

    def create_person(self, record: dict) -> int:
        return self._request("create_person", record=record)["person_id"]

    def list_people(self) -> list:
        return self._request("list_people")["people"]

    def get_person(self, person_id: int) -> dict:
        return self._request("get_person", person_id=person_id)["record"]

    def delete_person(self, person_id: int) -> None:
        self._request("delete_person", person_id=person_id)

    def log_event(self, table_name: str, event: str, record_id: int) -> None:
        self._request("log_event", table_name=table_name, event=event, record_id=record_id)

    def audit_log(self) -> list:
        return self._request("audit_log")["entries"]
