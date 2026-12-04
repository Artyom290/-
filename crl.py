"""Список отозванных сертификатов (CRL, RFC 5280, раздел 5)."""
import datetime
import sqlite3
import time
from contextlib import contextmanager

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

CRL_LIFETIME = datetime.timedelta(hours=24)      # срок действия одного выпуска CRL
REFRESH_BEFORE = datetime.timedelta(hours=1)     # обновляем заранее, до истечения

SCHEMA = """
CREATE TABLE IF NOT EXISTS crl_state (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    number        INTEGER NOT NULL,
    revoked_count INTEGER NOT NULL,
    next_update   REAL NOT NULL,
    der           BLOB NOT NULL
);
"""


def build_crl(ca_key, ca_cert, revoked: list[dict], number: int,
              now: datetime.datetime, lifetime=CRL_LIFETIME):
    """Собирает и подписывает CRL по записям реестра об отозванных сертификатах."""
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(now + lifetime)
        .add_extension(x509.CRLNumber(number), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    for rec in revoked:
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(int(rec["serial"], 16))
            .revocation_date(datetime.datetime.fromisoformat(rec["revoked_at"]))
        )
        reason = rec.get("revocation_reason")
        # RFC 5280, 5.3.1: причину «не указана» лучше опускать, а не записывать
        if reason and reason != "unspecified":
            entry = entry.add_extension(x509.CRLReason(x509.ReasonFlags[reason]),
                                        critical=False)
        builder = builder.add_revoked_certificate(entry.build())
    return builder.sign(ca_key, hashes.SHA256())


class CRLManager:
    """Выдаёт актуальный CRL: пересобирает его при новых отзывах и перед истечением."""

    def __init__(self, ca_key, ca_cert, registry, path: str = "ca.db",
                 lifetime=CRL_LIFETIME, clock=time.time):
        self.ca_key = ca_key
        self.ca_cert = ca_cert
        self.registry = registry
        self.path = path
        self.lifetime = lifetime
        self.clock = clock
        with self._db() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _db(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def current_der(self) -> bytes:
        now_ts = self.clock()
        revoked = self.registry.list("revoked")
        with self._db() as conn:
            conn.execute("BEGIN IMMEDIATE")   # номер CRL должен расти без повторов
            row = conn.execute("SELECT * FROM crl_state WHERE id = 1").fetchone()
            fresh = (
                row is not None
                and row["revoked_count"] == len(revoked)
                and now_ts < row["next_update"] - REFRESH_BEFORE.total_seconds()
            )
            if fresh:
                return bytes(row["der"])
            number = row["number"] + 1 if row else 1
            now = datetime.datetime.fromtimestamp(
                now_ts, datetime.timezone.utc).replace(microsecond=0)
            crl = build_crl(self.ca_key, self.ca_cert, revoked, number, now, self.lifetime)
            der = crl.public_bytes(serialization.Encoding.DER)
            conn.execute(
                "INSERT OR REPLACE INTO crl_state "
                "(id, number, revoked_count, next_update, der) VALUES (1, ?, ?, ?, ?)",
                (number, len(revoked), (now + self.lifetime).timestamp(), der),
            )
            return der