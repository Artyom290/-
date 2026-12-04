import datetime
import sqlite3
from contextlib import contextmanager

from cryptography import x509
from cryptography.hazmat.primitives import serialization

# Причины отзыва по RFC 5280 (раздел 5.3.1)
REVOCATION_REASONS = {
    "unspecified", "key_compromise", "ca_compromise", "affiliation_changed",
    "superseded", "cessation_of_operation", "certificate_hold", "privilege_withdrawn",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS certificates (
    serial            TEXT PRIMARY KEY,
    subject           TEXT NOT NULL,
    san               TEXT NOT NULL,
    not_before        TEXT NOT NULL,
    not_after         TEXT NOT NULL,
    pem               TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'revoked')),
    revoked_at        TEXT,
    revocation_reason TEXT,
    replaced_by       TEXT
);
"""


class RegistryError(Exception):
    """Ошибка работы с реестром сертификатов."""


def serial_to_hex(serial: int) -> str:
    # Серийный номер до 160 бит не помещается в обычное число SQLite, храним как текст
    return format(serial, "x")


def _norm(serial: str) -> str:
    """Приводит серийный номер к единому виду: openssl пишет его с двоеточиями,
    certutil с ведущим нулём, а format(n, 'x') ведущие нули отбрасывает."""
    s = serial.strip().lower().replace(":", "").replace(" ", "")
    if s.startswith("0x"):
        s = s[2:]
    return s.lstrip("0") or "0"


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


class Registry:
    def __init__(self, path: str = "ca.db"):
        self.path = path
        with self._db() as conn:
            conn.execute(SCHEMA)

    @contextmanager
    def _db(self):
        # Новое подключение на каждую операцию: безопасно для работы из API
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:  # фиксирует транзакцию или откатывает при ошибке
                yield conn
        finally:
            conn.close()

    def add(self, cert: x509.Certificate) -> str:
        """Записывает выпущенный сертификат в реестр, возвращает серийный номер."""
        serial = serial_to_hex(cert.serial_number)
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            san = ",".join(san_ext.value.get_values_for_type(x509.DNSName))
        except x509.ExtensionNotFound:
            san = ""
        try:
            with self._db() as conn:
                conn.execute(
                    "INSERT INTO certificates "
                    "(serial, subject, san, not_before, not_after, pem) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        serial,
                        cert.subject.rfc4514_string(),
                        san,
                        cert.not_valid_before_utc.isoformat(timespec="seconds"),
                        cert.not_valid_after_utc.isoformat(timespec="seconds"),
                        cert.public_bytes(serialization.Encoding.PEM).decode(),
                    ),
                )
        except sqlite3.IntegrityError:
            raise RegistryError("сертификат с таким серийным номером уже есть")
        return serial

    def get(self, serial: str):
        with self._db() as conn:
            row = conn.execute(
                "SELECT * FROM certificates WHERE serial = ?", (_norm(serial),)
            ).fetchone()
        return dict(row) if row else None

    def list(self, status: str | None = None) -> list[dict]:
        with self._db() as conn:
            if status is None:
                rows = conn.execute(
                    "SELECT * FROM certificates ORDER BY not_before").fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM certificates WHERE status = ? ORDER BY not_before",
                    (status,),
                ).fetchall()
        return [dict(r) for r in rows]

    def revoke(self, serial: str, reason: str = "unspecified") -> None:
        if reason not in REVOCATION_REASONS:
            raise RegistryError(f"недопустимая причина отзыва: {reason}")
        serial = _norm(serial)
        with self._db() as conn:
            row = conn.execute(
                "SELECT status FROM certificates WHERE serial = ?", (serial,)
            ).fetchone()
            if row is None:
                raise RegistryError("сертификат не найден")
            if row["status"] == "revoked":
                raise RegistryError("сертификат уже отозван")
            conn.execute(
                "UPDATE certificates SET status = 'revoked', revoked_at = ?, "
                "revocation_reason = ? WHERE serial = ?",
                (_now(), reason, serial),
            )

    def mark_replaced(self, old_serial: str, new_serial: str) -> None:
        """Отмечает, что сертификат заменён новым (используется при перевыпуске)."""
        with self._db() as conn:
            cur = conn.execute(
                "UPDATE certificates SET replaced_by = ? WHERE serial = ?",
                (_norm(new_serial), _norm(old_serial)),
            )
            if cur.rowcount == 0:
                raise RegistryError("сертификат не найден")