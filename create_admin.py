"""Создание администратора УЦ: пароль + секрет для приложения-аутентификатора."""
import getpass
import sys
import time

import pyotp

from auth import MIN_PASSWORD_LEN, AdminStore, verify_totp

ISSUER = "Test Org CA"

username = input("Имя администратора: ").strip()
password = getpass.getpass(f"Пароль (не короче {MIN_PASSWORD_LEN} символов): ")
if password != getpass.getpass("Повторите пароль: "):
    sys.exit("Пароли не совпадают, администратор не создан")

secret = pyotp.random_base32()
print()
print("Добавьте аккаунт в приложение-аутентификатор (Google Authenticator,")
print("Microsoft Authenticator, Aegis и т.п.): выберите ввод ключа вручную.")
print("  Секретный ключ:", " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)))
print("  Ссылка otpauth:", pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER))
print("Секрет показывается один раз и нигде не сохраняется открытым текстом на экране.")
print()

code = input("Введите текущий 6-значный код из приложения для подтверждения: ").strip()
counter = verify_totp(secret, code, 0, time.time())
if counter is None:
    sys.exit("Код неверный, администратор не создан")

try:
    AdminStore().create_admin(username, password, secret, last_totp_counter=counter)
except ValueError as e:
    sys.exit(f"Ошибка: {e}")
print(f"Администратор '{username}' создан.")