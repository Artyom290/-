"""Отзыв сертификата через API (вход с паролем и кодом MFA)."""
import getpass
import sys

import httpx
from cryptography import x509

BASE = "http://127.0.0.1:8000"

if len(sys.argv) != 2:
    sys.exit("Использование: python revoke_client.py cert.pem")
with open(sys.argv[1], "rb") as f:
    cert = x509.load_pem_x509_certificate(f.read())
serial = format(cert.serial_number, "x")

username = input("Имя администратора: ").strip()
password = getpass.getpass("Пароль: ")
otp = input("Код из приложения-аутентификатора: ").strip()

with httpx.Client(timeout=10) as client:
    r = client.post(BASE + "/auth/login",
                    json={"username": username, "password": password, "otp": otp})
    if r.status_code != 200:
        sys.exit(f"Вход не выполнен: {r.status_code}")
    auth = {"Authorization": "Bearer " + r.json()["access_token"]}
    r = client.post(f"{BASE}/certificates/{serial}/revoke",
                    params={"reason": "key_compromise"}, headers=auth)
    print("Отзыв сертификата", serial, "->", r.status_code, r.json())