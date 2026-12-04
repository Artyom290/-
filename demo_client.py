"""Демонстрация работы API: вход с MFA, выпуск, отказ по плохому CSR, повтор кода."""
import getpass

import httpx

BASE = "http://127.0.0.1:8000"
EST = BASE + "/.well-known/est"

username = input("Имя администратора: ").strip()
password = getpass.getpass("Пароль: ")
otp = input("Код из приложения-аутентификатора: ").strip()
creds = {"username": username, "password": password, "otp": otp}

with httpx.Client(timeout=10) as client:
    print("\n1. Список сертификатов БЕЗ входа:", client.get(BASE + "/certificates").status_code)

    r = client.post(BASE + "/auth/login", json=creds)
    print("2. Вход с паролем и кодом:", r.status_code)
    if r.status_code != 200:
        raise SystemExit(r.text)
    auth = {"Authorization": "Bearer " + r.json()["access_token"]}

    r = client.get(BASE + "/certificates", headers=auth)
    print("3. Список сертификатов С токеном:", r.status_code, "записей:", len(r.json()))

    with open("request.csr", "rb") as f:
        r = client.post(EST + "/simpleenroll", content=f.read(), headers=auth)
    print("4. Выпуск по хорошему CSR:", r.status_code)
    if r.status_code == 200:
        with open("api_cert.pem", "wb") as f:
            f.write(r.content)
            
    with open("evil.csr", "rb") as f:
        r = client.post(EST + "/simpleenroll", content=f.read(), headers=auth)
    print("5. Выпуск по плохому CSR:", r.status_code, r.json()["detail"])

    r = client.post(BASE + "/auth/login", json=creds)
    print("6. Повторный вход тем же кодом:", r.status_code, r.json()["detail"])


    r = client.get(BASE + "/audit", params={"limit": 8}, headers=auth)
    print("\n7. Последние записи журнала аудита:")
    for e in reversed(r.json()):
        print(f"   #{e['id']} {e['ts']} {e['actor']} {e['action']} {e['outcome']} {e['details'][:60]}")
    r = client.get(BASE + "/audit/verify", headers=auth)
    print("8. Проверка целостности журнала:", r.json())