import hashlib
import sqlite3

import pyotp
import pytest

from auth import (LOCKOUT_SECONDS, MAX_FAILED_ATTEMPTS, TOKEN_TTL_SECONDS, AdminStore,
                  AuthError, hash_password, verify_password, verify_totp)

PASSWORD = "correct horse battery"
SECRET = pyotp.random_base32()
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"   # ASCII "12345678901234567890", base32


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def code_at(t, offset=0, secret=SECRET):
    return pyotp.TOTP(secret).generate_otp(int(t // 30) + offset)


def make_store(tmp_path):
    clock = Clock()
    store = AdminStore(str(tmp_path / "auth.db"), clock=clock)
    store.create_admin("alice", PASSWORD, SECRET)
    return store, clock


# ---------- пароли ----------

def test_password_hash_roundtrip():
    stored = hash_password(PASSWORD)
    assert stored.startswith("scrypt$")
    assert verify_password(PASSWORD, stored)
    assert not verify_password("wrong password", stored)


def test_password_hashes_are_salted():
    assert hash_password(PASSWORD) != hash_password(PASSWORD)


# ---------- TOTP ----------

def test_totp_rfc6238_test_vectors():
    # Приложение B RFC 6238 (SHA-1): последние 6 цифр восьмизначных кодов
    assert verify_totp(RFC_SECRET, "287082", 0, 59) == 1
    assert verify_totp(RFC_SECRET, "081804", 0, 1111111109) == 37037036
    assert verify_totp(RFC_SECRET, "050471", 0, 1111111111) == 37037037


def test_totp_window_and_replay():
    t = 1_800_000_000.0
    current = int(t // 30)
    assert verify_totp(SECRET, code_at(t), 0, t) == current
    assert verify_totp(SECRET, code_at(t, -1), 0, t) == current - 1
    assert verify_totp(SECRET, code_at(t, 1), 0, t) == current + 1
    assert verify_totp(SECRET, code_at(t, 2), 0, t) is None        # вне окна
    assert verify_totp(SECRET, code_at(t), current, t) is None     # повтор кода


def test_totp_rejects_malformed_codes():
    for bad in ("", "12345", "1234567", "abcdef", "12 456", "١٢٣٤٥٦"):
        assert verify_totp(SECRET, bad, 0, 1_800_000_000.0) is None


# ---------- вход ----------

def test_login_returns_token_and_verifies(tmp_path):
    store, clock = make_store(tmp_path)
    token = store.login("alice", PASSWORD, code_at(clock.t))
    assert store.verify_token(token) == "alice"
    assert store.verify_token("not-a-token") is None


def test_token_is_not_stored_in_plaintext(tmp_path):
    store, clock = make_store(tmp_path)
    token = store.login("alice", PASSWORD, code_at(clock.t))
    rows = sqlite3.connect(store.path).execute("SELECT token_hash FROM sessions").fetchall()
    assert rows == [(hashlib.sha256(token.encode()).hexdigest(),)]


def test_password_alone_is_not_enough(tmp_path):
    store, clock = make_store(tmp_path)
    for otp in ("", "000000", "abcdef"):
        with pytest.raises(AuthError):
            store.login("alice", PASSWORD, otp)


def test_otp_alone_is_not_enough(tmp_path):
    store, clock = make_store(tmp_path)
    with pytest.raises(AuthError):
        store.login("alice", "wrong password!!", code_at(clock.t))


def test_unknown_user_and_wrong_credentials_look_the_same(tmp_path):
    store, clock = make_store(tmp_path)
    messages = set()
    for user, pwd in (("nobody", PASSWORD), ("alice", "wrong password!!")):
        with pytest.raises(AuthError) as exc:
            store.login(user, pwd, code_at(clock.t))
        messages.add(str(exc.value))
    assert len(messages) == 1


def test_code_cannot_be_reused(tmp_path):
    store, clock = make_store(tmp_path)
    code = code_at(clock.t)
    store.login("alice", PASSWORD, code)
    with pytest.raises(AuthError):
        store.login("alice", PASSWORD, code)
    clock.advance(30)                       # следующий интервал: новый код подходит
    store.login("alice", PASSWORD, code_at(clock.t))


def test_lockout_after_repeated_failures(tmp_path):
    store, clock = make_store(tmp_path)
    for _ in range(MAX_FAILED_ATTEMPTS):
        with pytest.raises(AuthError):
            store.login("alice", "wrong password!!", "000000")
    with pytest.raises(AuthError):          # даже верные данные отклоняются
        store.login("alice", PASSWORD, code_at(clock.t))
    clock.advance(LOCKOUT_SECONDS + 1)
    store.login("alice", PASSWORD, code_at(clock.t))


def test_failed_counter_resets_after_success(tmp_path):
    store, clock = make_store(tmp_path)
    for _ in range(MAX_FAILED_ATTEMPTS - 1):
        with pytest.raises(AuthError):
            store.login("alice", "wrong password!!", "000000")
    store.login("alice", PASSWORD, code_at(clock.t))
    for _ in range(MAX_FAILED_ATTEMPTS - 1):
        with pytest.raises(AuthError):
            store.login("alice", "wrong password!!", "000000")
    clock.advance(30)
    store.login("alice", PASSWORD, code_at(clock.t))   # блокировки нет


# ---------- сессии ----------

def test_token_expires(tmp_path):
    store, clock = make_store(tmp_path)
    token = store.login("alice", PASSWORD, code_at(clock.t))
    clock.advance(TOKEN_TTL_SECONDS - 1)
    assert store.verify_token(token) == "alice"
    clock.advance(2)
    assert store.verify_token(token) is None


def test_logout_invalidates_token(tmp_path):
    store, clock = make_store(tmp_path)
    token = store.login("alice", PASSWORD, code_at(clock.t))
    store.logout(token)
    assert store.verify_token(token) is None


# ---------- создание администратора ----------

def test_create_admin_validation(tmp_path):
    store = AdminStore(str(tmp_path / "auth.db"))
    with pytest.raises(ValueError):
        store.create_admin("alice", "short", SECRET)                 # короткий пароль
    with pytest.raises(ValueError):
        store.create_admin("a b", PASSWORD, SECRET)                  # плохое имя
    with pytest.raises(ValueError):
        store.create_admin("alice", PASSWORD, "TOOSHORT")            # короткий секрет
    with pytest.raises(ValueError):
        store.create_admin("alice", PASSWORD, "1" * 32)              # не base32
    store.create_admin("alice", PASSWORD, SECRET)
    with pytest.raises(ValueError):
        store.create_admin("alice", PASSWORD, SECRET)                # дубликат