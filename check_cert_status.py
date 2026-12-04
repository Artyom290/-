"""Проверка статуса сертификата так, как это делает клиент: по списку CRL."""
import datetime
import sys

import httpx
from cryptography import x509

if len(sys.argv) != 2:
    sys.exit("Использование: python check_cert_status.py cert.pem")

with open(sys.argv[1], "rb") as f:
    cert = x509.load_pem_x509_certificate(f.read())
with open("ca_cert.pem", "rb") as f:
    ca = x509.load_pem_x509_certificate(f.read())

cert.verify_directly_issued_by(ca)
print("Подпись сертификата проверена ключом УЦ")
if cert.not_valid_after_utc <= datetime.datetime.now(datetime.timezone.utc):
    sys.exit("Срок действия сертификата истёк")

try:
    cdp = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    url = cdp[0].full_name[0].value
except x509.ExtensionNotFound:
    sys.exit("В сертификате нет адреса CRL: проверить статус нельзя")
print("Адрес CRL из сертификата:", url)

crl = x509.load_der_x509_crl(httpx.get(url, timeout=10).content)
if not crl.is_signature_valid(ca.public_key()):
    sys.exit("ОШИБКА: подпись CRL неверна, ему доверять нельзя")
if crl.next_update_utc <= datetime.datetime.now(datetime.timezone.utc):
    sys.exit("ОШИБКА: CRL просрочен, статус неизвестен")
number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
print(f"CRL №{number}: подпись верна, действует до {crl.next_update_utc}")

entry = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
if entry is None:
    print("РЕЗУЛЬТАТ: сертификат НЕ отозван")
else:
    try:
        reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason.name
    except x509.ExtensionNotFound:
        reason = "не указана"
    print(f"РЕЗУЛЬТАТ: сертификат ОТОЗВАН {entry.revocation_date_utc}, причина: {reason}")