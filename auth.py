"""Аутентификация администратора УЦ: пароль + одноразовый код TOTP (RFC 6238)."""
import base64
import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager

import pyotp

MIN_PASSWORD_LEN = 12
MIN_SECRET_LEN = 32            # 32 символа base32 = 160 бит (рекомендация RFC 4226)
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
TOKEN_TTL_SECONDS = 900
TOTP_INTERVAL = 30
TOTP_WINDOW = 1                # допускаем соседние интервалы (расхождение часов)

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
GENERIC_ERROR = "неверные учётные данные или учётная запись временно заблокирована"

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins (
    username          TEXT PRIMARY KEY,
    password_hash     TEXT NOT NULL,
    totp_secret       TEXT NOT NULL,
    last_totp_counter INTEGER NOT NULL DEFAULT 0,
    failed_attempts   INTEGER NOT NULL DEFAULT 0,
    locked_until      REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    expires_at REAL NOT NULL
);
"""


class AuthError(Exception):
    """Вход не выполнен или токен недействителен (HTTP 401)."""


# ---------- Пароли ----------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt,
                        n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return "$".join(["scrypt", str(SCRYPT_N), str(SCRYPT_R), str(SCRYPT_P),
                     base64.b64encode(salt).decode(), base64.b64encode(dk).decode()])


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.scrypt(password.encode(), salt=salt, n=int(n), r=int(r),
                            p=int(p), dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


_dummy_hash = None


def _dummy():
    """Хеш-пустышка: для несуществующего пользователя тратим столько же времени."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password("dummy-password-for-timing")
    return _dummy_hash


# ---------- Одноразовые коды TOTP ----------

def verify_totp(secret: str, code: str, last_counter: int, now: float):
    """Возвращает номер интервала, по которому принят код, или None.

    Код принимается только один раз: номер интервала должен быть больше
    последнего использованного (RFC 6238, раздел 5.2).
    """
    if not (len(code) == 6 and code.isascii() and code.isdigit()):
        return None
    totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
    current = int(now // TOTP_INTERVAL)
    matched = None
    for offset in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
        if hmac.compare_digest(totp.generate_otp(current + offset), code):
            matched = current + offset
    if matched is None or matched <= last_counter:
        return None
    return matched


def _check_secret(secret: str) -> None:
    if len(secret) < MIN_SECRET_LEN:
        raise ValueError(f"секрет TOTP короче {MIN_SECRET_LEN} символов")
    try:
        base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    except Exception:
        raise ValueError("секрет TOTP не в формате base32")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# ---------- Хранилище администраторов и сессий ----------

class AdminStore:
    def __init__(self, path: str = "ca.db", clock=time.time):
        self.path = path
        self.clock = clock
        with self._db() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _db(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def create_admin(self, username: str, password: str, totp_secret: str,
                     last_totp_counter: int = 0) -> None:
        if not USERNAME_RE.match(username):
            raise ValueError("имя: 3-32 символа (латиница, цифры, _ . -)")
        if len(password) < MIN_PASSWORD_LEN:
            raise ValueError(f"пароль короче {MIN_PASSWORD_LEN} символов")
        _check_secret(totp_secret)
        try:
            with self._db() as conn:
                conn.execute(
                    "INSERT INTO admins (username, password_hash, totp_secret, "
                    "last_totp_counter) VALUES (?, ?, ?, ?)",
                    (username, hash_password(password), totp_secret, last_totp_counter),
                )
        except sqlite3.IntegrityError:
            raise ValueError("администратор с таким именем уже есть")

    def login(self, username: str, password: str, code: str) -> str:
        """Проверяет ОБА фактора и выдаёт токен сессии. Одним паролем войти нельзя."""
        now = self.clock()
        failed = False
        token = None
        with self._db() as conn:
            row = conn.execute("SELECT * FROM admins WHERE username = ?",
                               (username,)).fetchone()
            if row is None:
                verify_password(password, _dummy())
                failed = True
            elif row["locked_until"] > now:
                failed = True
            else:
                password_ok = verify_password(password, row["password_hash"])
                counter = verify_totp(row["totp_secret"], code,
                                      row["last_totp_counter"], now)
                if password_ok and counter is not None:
                    token = secrets.token_urlsafe(32)
                    conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
                    conn.execute(
                        "INSERT INTO sessions (token_hash, username, expires_at) "
                        "VALUES (?, ?, ?)",
                        (_sha256(token), username, now + TOKEN_TTL_SECONDS),
                    )
                    conn.execute(
                        "UPDATE admins SET failed_attempts = 0, locked_until = 0, "
                        "last_totp_counter = ? WHERE username = ?",
                        (counter, username),
                    )
                else:
                    failed = True
                    attempts = row["failed_attempts"] + 1
                    locked_until = 0
                    if attempts >= MAX_FAILED_ATTEMPTS:
                        locked_until, attempts = now + LOCKOUT_SECONDS, 0
                    conn.execute(
                        "UPDATE admins SET failed_attempts = ?, locked_until = ? "
                        "WHERE username = ?",
                        (attempts, locked_until, username),
                    )
        # исключение бросаем после выхода из with, чтобы счётчик неудач сохранился
        if failed:
            raise AuthError(GENERIC_ERROR)
        return token

    def verify_token(self, token: str):
        """Возвращает имя администратора или None."""
        now = self.clock()
        with self._db() as conn:
            row = conn.execute(
                "SELECT username, expires_at FROM sessions WHERE token_hash = ?",
                (_sha256(token),),
            ).fetchone()
            if row is None:
                return None
            if row["expires_at"] <= now:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?",
                             (_sha256(token),))
                return None
            return row["username"]

    def logout(self, token: str) -> None:
        with self._db() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_sha256(token),))