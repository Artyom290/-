import getpass
import sys

from cryptography.hazmat.primitives import serialization

from ca_core import CSRRejected, issue_certificate, load_ca

from registry import Registry

csr_path = sys.argv[1] if len(sys.argv) > 1 else "request.csr"
out_path = sys.argv[2] if len(sys.argv) > 2 else "cert.pem"

password = getpass.getpass("Пароль ключа УЦ: ").encode()
ca_key, ca_cert = load_ca("ca_key.pem", "ca_cert.pem", password)

with open(csr_path, "rb") as f:
    data = f.read()

try:
    cert = issue_certificate(data, ca_key, ca_cert)
except CSRRejected as e:
    print("Отказ в выпуске сертификата:")
    for err in e.errors:
        print(" -", err)
    sys.exit(1)

with open(out_path, "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

cert.verify_directly_issued_by(ca_cert)
print("Сертификат выпущен:", out_path)
print("Subject:", cert.subject.rfc4514_string())
print("Серийный номер:", cert.serial_number)
print("Действует до:", cert.not_valid_after_utc)

serial = Registry().add(cert)
print("Записан в реестр ca.db, серийный номер (hex):", serial)