import sqlite3
import threading

import pytest

from audit import AuditLog


def make_log(tmp_path):
    return AuditLog(str(tmp_path / "audit.db"))


def tamper(path, *statements):
    """Имитация атакующего с доступом к файлу базы: сначала снимает защитные триггеры."""
    conn = sqlite3.connect(path)
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("DROP TRIGGER audit_no_delete")
    for sql in statements:
        conn.execute(sql)
    conn.commit()
    conn.close()


def fill(log, n=4):
    for i in range(n):
        log.record("alice", "enroll", f"serial{i}", "ok", f"detail {i}", "127.0.0.1")


def test_empty_log_is_valid(tmp_path):
    assert make_log(tmp_path).verify() == (True, 0, None)


def test_record_and_read_newest_first(tmp_path):
    log = make_log(tmp_path)
    fill(log, 3)
    entries = log.entries()
    assert [e["target"] for e in entries] == ["serial2", "serial1", "serial0"]
    assert entries[0]["actor"] == "alice" and entries[0]["ip"] == "127.0.0.1"
    assert len(log.entries(limit=2)) == 2


def test_chain_is_valid_after_many_records(tmp_path):
    log = make_log(tmp_path)
    fill(log, 10)
    assert log.verify() == (True, 10, None)


def test_entries_cannot_be_updated(tmp_path):
    log = make_log(tmp_path)
    fill(log)
    conn = sqlite3.connect(log.path)
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit_log SET outcome = 'ok' WHERE id = 1")
    conn.close()


def test_entries_cannot_be_deleted(tmp_path):
    log = make_log(tmp_path)
    fill(log)
    conn = sqlite3.connect(log.path)
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit_log WHERE id = 1")
    conn.close()


def test_modified_entry_is_detected(tmp_path):
    log = make_log(tmp_path)
    fill(log)
    tamper(log.path, "UPDATE audit_log SET outcome = 'ok', details = 'forged' WHERE id = 2")
    ok, count, broken = log.verify()
    assert ok is False and broken == 2


def test_deleted_middle_entry_is_detected(tmp_path):
    log = make_log(tmp_path)
    fill(log)
    tamper(log.path, "DELETE FROM audit_log WHERE id = 2")
    ok, count, broken = log.verify()
    assert ok is False and broken == 3


def test_deleted_first_entry_is_detected(tmp_path):
    log = make_log(tmp_path)
    fill(log)
    tamper(log.path, "DELETE FROM audit_log WHERE id = 1")
    ok, count, broken = log.verify()
    assert ok is False and broken == 2


def test_control_characters_are_removed(tmp_path):
    log = make_log(tmp_path)
    log.record("bob\nFAKE ENTRY", "login", "-", "failed", "line1\r\nline2")
    entry = log.entries()[0]
    assert "\n" not in entry["actor"] and "\r" not in entry["details"]
    assert log.verify()[0] is True


def test_long_values_are_truncated(tmp_path):
    log = make_log(tmp_path)
    log.record("a" * 1000, "login", "t" * 1000, "failed", "d" * 5000)
    e = log.entries()[0]
    assert len(e["actor"]) == 64 and len(e["target"]) == 80 and len(e["details"]) == 500


def test_concurrent_writers_keep_chain_intact(tmp_path):
    log = make_log(tmp_path)

    def worker(n):
        for i in range(5):
            log.record(f"user{n}", "enroll", f"s{n}-{i}")

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert log.verify() == (True, 40, None)