import re

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives.asymmetric import rsa, ec

# ---------- Политика УЦ (в записке: раздел 2.5) ----------
MAX_CSR_SIZE = 16 * 1024                      # защита от слишком больших запросов
RSA_MIN_BITS, RSA_MAX_BITS = 2048, 8192
ALLOWED_CURVES = {"secp256r1", "secp384r1"}
ALLOWED_HASHES = {"sha256", "sha384", "sha512"}
ALLOWED_DOMAIN = "example.local"              # корпоративный домен
REQUIRED_ORG = "Test Org"
MAX_SAN_COUNT = 10
ALLOWED_SUBJECT_OIDS = {
    NameOID.COUNTRY_NAME,
    NameOID.ORGANIZATION_NAME,
    NameOID.ORGANIZATIONAL_UNIT_NAME,
    NameOID.COMMON_NAME,
}
ALLOWED_EXTENSIONS = {
    x509.SubjectAlternativeName,
    x509.KeyUsage,
    x509.ExtendedKeyUsage,
    x509.BasicConstraints,
}
ALLOWED_EKU = {ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH}
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def validate_csr(data: bytes) -> list[str]:
    """Проверяет CSR по политике. Пустой список означает, что запрос допустим."""
    errors = []

    # R1. Размер и формат
    if len(data) > MAX_CSR_SIZE:
        return ["R1: CSR слишком большой"]
    try:
        if data.lstrip().startswith(b"-----BEGIN"):
            csr = x509.load_pem_x509_csr(data)
        else:
            csr = x509.load_der_x509_csr(data)
    except Exception:
        return ["R1: не удалось разобрать CSR"]

    # R2. Подпись CSR (если неверна, остальное смотреть бессмысленно)
    if not csr.is_signature_valid:
        return ["R2: подпись CSR неверна"]

    # R3. Алгоритм и длина открытого ключа
    try:
        pub = csr.public_key()
    except Exception:
        return ["R3: неподдерживаемый тип ключа"]
    if isinstance(pub, rsa.RSAPublicKey):
        if not RSA_MIN_BITS <= pub.key_size <= RSA_MAX_BITS:
            errors.append(f"R3: длина RSA-ключа {pub.key_size} бит вне диапазона "
                          f"{RSA_MIN_BITS}-{RSA_MAX_BITS}")
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.curve.name not in ALLOWED_CURVES:
            errors.append(f"R3: недопустимая кривая {pub.curve.name}")
    else:
        errors.append("R3: недопустимый тип ключа")

    # R4. Хеш-функция подписи
    h = csr.signature_hash_algorithm
    if h is None or h.name not in ALLOWED_HASHES:
        errors.append(f"R4: недопустимый хеш подписи ({h.name if h else 'нет'})")

    # R5. Subject
    subject = csr.subject
    for attr in subject:
        if attr.oid not in ALLOWED_SUBJECT_OIDS:
            errors.append(f"R5: недопустимое поле Subject {attr.oid.dotted_string}")
    cns = subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    orgs = subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    if len(cns) != 1:
        errors.append("R5: в Subject должно быть ровно одно поле CN")
    if [o.value for o in orgs] != [REQUIRED_ORG]:
        errors.append(f"R5: организация должна быть '{REQUIRED_ORG}'")

    # R6. Расширения: белый список, запрет прав УЦ
    try:
        exts = list(csr.extensions)
    except Exception:
        errors.append("R6: расширения CSR повреждены или не поддерживаются")
        return errors
    for ext in exts:
        v = ext.value
        if type(v) not in ALLOWED_EXTENSIONS:
            errors.append(f"R6: недопустимое расширение {ext.oid.dotted_string}")
        elif isinstance(v, x509.BasicConstraints) and v.ca:
            errors.append("R6: запрошены права УЦ (CA:TRUE)")
        elif isinstance(v, x509.KeyUsage) and (v.key_cert_sign or v.crl_sign):
            errors.append("R6: запрошено право подписи сертификатов или CRL")
        elif isinstance(v, x509.ExtendedKeyUsage) and not set(v) <= ALLOWED_EKU:
            errors.append("R6: недопустимое назначение ключа (EKU)")

    # R7. SAN: обязателен, только DNS, только из корпоративного домена
    sans = [e.value for e in exts if isinstance(e.value, x509.SubjectAlternativeName)]
    if not sans:
        errors.append("R7: SAN отсутствует")
    else:
        san = sans[0]
        dns = san.get_values_for_type(x509.DNSName)
        if len(list(san)) != len(dns):
            errors.append("R7: в SAN разрешены только DNS-имена")
        if len(dns) > MAX_SAN_COUNT:
            errors.append(f"R7: в SAN больше {MAX_SAN_COUNT} имён")
        for name in dns:
            n = name.lower()
            if n.startswith("*"):
                errors.append(f"R7: wildcard-имена запрещены ({name})")
            elif not HOSTNAME_RE.match(n):
                errors.append(f"R7: некорректное имя {name!r}")
            elif not (n == ALLOWED_DOMAIN or n.endswith("." + ALLOWED_DOMAIN)):
                errors.append(f"R7: имя {name} вне домена {ALLOWED_DOMAIN}")
        if len(cns) == 1 and cns[0].value.lower() not in [d.lower() for d in dns]:
            errors.append("R7: CN отсутствует среди имён SAN")

    return errors