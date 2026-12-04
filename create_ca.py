import datetime
import getpass

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# 1. Пароль для защиты закрытого ключа УЦ (при вводе символы не отображаются)
password = getpass.getpass("Придумайте пароль для ключа УЦ: ").encode()

# 2. Пара ключей УЦ (4096 бит: ключ УЦ должен быть надёжнее обычного)
ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

# 3. Имя УЦ. У корневого сертификата Subject и Issuer совпадают
name = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
    x509.NameAttribute(NameOID.COMMON_NAME, "Test Org Root CA"),
])

# 4. Самоподписанный сертификат на 10 лет
now = datetime.datetime.now(datetime.timezone.utc)
ca_cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + datetime.timedelta(days=3650))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(
        x509.KeyUsage(
            digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False,
        ),
        critical=True,
    )
    .add_extension(
        x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
        critical=False,
    )
    .sign(ca_key, hashes.SHA256())
)

# 5. Сохраняем: ключ зашифрованным, сертификат открытым
with open("ca_key.pem", "wb") as f:
    f.write(ca_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.BestAvailableEncryption(password),
    ))
with open("ca_cert.pem", "wb") as f:
    f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

# 6. Смотрим, что получилось
print("Subject:", ca_cert.subject.rfc4514_string())
print("Issuer: ", ca_cert.issuer.rfc4514_string())
print("Действует с:", ca_cert.not_valid_before_utc)
print("Действует до:", ca_cert.not_valid_after_utc)
bc = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints)
print("Это УЦ (CA:TRUE):", bc.value.ca)