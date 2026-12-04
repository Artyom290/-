"""Журнал аудита: только добавление записей, с цепочкой хешей против подмены."""
import datetime
import hashlib
import json
import re
import sqlite3
import time
from contextlib import contextmanager

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL,
    outcome    TEXT NOT NULL,
    details    TEXT NOT NULL,
    ip         TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'журнал аудита нельзя изменять'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'журнал аудита нельзя удалять'); END;
"""

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _clean(value, limit: int) -> str:
    """Убирает управляющие символы (защита от подделки строк журнала) и обрезает."""
    return _CONTROL_CHARS.sub(" ", str(value))[:limit]


def _entry_hash(prev_hash: str, fields: list) -> str:
    payload = json.dumps(fields, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((prev_hash + payload).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str = "ca.db", clock=time.time):
        self.path = path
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

    def record(self, actor, action, target="-", outcome="ok", details="", ip="-") -> int:
        """Добавляет запись в конец журнала и возвращает её номер."""
        ts = datetime.datetime.fromtimestamp(
            self.clock(), datetime.timezone.utc).isoformat(timespec="seconds")
        fields = [ts, _clean(actor, 64), _clean(action, 32), _clean(target, 80),
                  _clean(outcome, 16), _clean(details, 500), _clean(ip, 45)]
        with self._db() as conn:
            conn.execute("BEGIN IMMEDIATE")   # писатели ждут друг друга: цепочка не рвётся
            row = conn.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["entry_hash"] if row else GENESIS
            cur = conn.execute(
                "INSERT INTO audit_log (ts, actor, action, target, outcome, details, "
                "ip, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (*fields, prev, _entry_hash(prev, fields)),
            )
            return cur.lastrowid

    def entries(self, limit: int = 100) -> list[dict]:
        """Последние записи, новые первыми."""
        with self._db() as conn:
            rows = conn.execute(
                "SELECT id, ts, actor, action, target, outcome, details, ip "
                "FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def verify(self):
        """Проверяет цепочку хешей. Возвращает (целостна, число записей, номер первой испорченной)."""
        prev = GENESIS
        count = 0
        with self._db() as conn:
            for r in conn.execute("SELECT * FROM audit_log ORDER BY id"):
                fields = [r["ts"], r["actor"], r["action"], r["target"],
                          r["outcome"], r["details"], r["ip"]]
                if r["prev_hash"] != prev or r["entry_hash"] != _entry_hash(prev, fields):
                    return False, count, r["id"]
                prev = r["entry_hash"]
                count += 1
        return True, count, None