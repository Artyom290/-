from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# 1. Пара ключей: закрытый остаётся у заявителя
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# 2. Заявление (CSR): кто я, какое имя прошу, и подпись закрытым ключом
csr = (
    x509.CertificateSigningRequestBuilder()
    .subject_name(x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
        x509.NameAttribute(NameOID.COMMON_NAME, "test.example.local"),
    ]))
    .add_extension(
        x509.SubjectAlternativeName([x509.DNSName("test.example.local")]),
        critical=False,
    )
    .sign(key, hashes.SHA256())
)

# 3. Сохраняем в файлы
with open("key.pem", "wb") as f:
    f.write(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))
with open("request.csr", "wb") as f:
    f.write(csr.public_bytes(serialization.Encoding.PEM))

# 4. Смотрим, что получилось
san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
print("Subject:", csr.subject.rfc4514_string())
print("SAN:", san.value.get_values_for_type(x509.DNSName))
print("Алгоритм ключа и длина:", type(csr.public_key()).__name__, csr.public_key().key_size)
print("Подпись CSR корректна:", csr.is_signature_valid)