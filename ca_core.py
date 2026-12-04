import datetime

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization

from csr_policy import validate_csr

CERT_LIFETIME_DAYS = 90


class CSRRejected(Exception):
    """CSR не прошёл проверку по политике."""

    def __init__(self, errors):
        super().__init__("; ".join(errors))
        self.errors = errors


def load_ca(key_path, cert_path, password: bytes):
    """Загружает ключ (с паролем) и сертификат УЦ."""
    with open(key_path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=password)
    with open(cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return key, cert


def _load_csr(data: bytes) -> x509.CertificateSigningRequest:
    if data.lstrip().startswith(b"-----BEGIN"):
        return x509.load_pem_x509_csr(data)
    return x509.load_der_x509_csr(data)


def issue_certificate(csr_data: bytes, ca_key, ca_cert, crl_url: str | None = None) -> x509.Certificate:
    """Выпускает сертификат по CSR. При нарушении политики бросает CSRRejected."""
    # 1. Сначала строгая проверка по политике
    errors = validate_csr(csr_data)
    if errors:
        raise CSRRejected(errors)
    csr = _load_csr(csr_data)

    # 2. Из CSR берём только ключ, Subject и SAN; остальное задаёт УЦ
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value

    # 3. Срок: 90 дней, но не дольше срока жизни самого УЦ
    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = min(now + datetime.timedelta(days=CERT_LIFETIME_DAYS),
                    ca_cert.not_valid_after_utc)

    builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(san, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
            critical=False,
        )
    )
    # 4. Где клиентам искать список отозванных сертификатов
    if crl_url:
        builder = builder.add_extension(
            x509.CRLDistributionPoints([
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(crl_url)],
                    relative_name=None, crl_issuer=None, reasons=None,
                )
            ]),
            critical=False,
        )
    return builder.sign(ca_key, hashes.SHA256())