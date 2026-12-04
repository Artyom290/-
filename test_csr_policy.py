import ipaddress

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec

from csr_policy import validate_csr

RSA2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA1024 = rsa.generate_private_key(public_exponent=65537, key_size=1024)


def make_csr(key=RSA2048, cn="app.example.local", org="Test Org",
             san=("app.example.local",), ca=None, hash_alg=None):
    """Собирает тестовый CSR; san=None означает 'без SAN'."""
    attrs = [
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ]
    b = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(attrs))
    if san is not None:
        names = [x509.DNSName(n) if isinstance(n, str) else n for n in san]
        b = b.add_extension(x509.SubjectAlternativeName(names), critical=False)
    if ca is not None:
        b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    return b.sign(key, hash_alg or hashes.SHA256())


def pem(csr):
    return csr.public_bytes(serialization.Encoding.PEM)


def rejected_by(data, rule):
    return any(e.startswith(rule) for e in validate_csr(data))


def test_valid_csr_passes():
    assert validate_csr(pem(make_csr())) == []


def test_ec_p256_passes():
    key = ec.generate_private_key(ec.SECP256R1())
    assert validate_csr(pem(make_csr(key=key))) == []


def test_garbage_rejected():
    assert rejected_by(b"hello", "R1")


def test_oversized_rejected():
    assert rejected_by(b"A" * 20000, "R1")


def test_tampered_signature_rejected():
    der = make_csr().public_bytes(serialization.Encoding.DER)
    bad = der[:-1] + bytes([der[-1] ^ 0xFF])
    assert rejected_by(bad, "R2")


def test_weak_rsa_rejected():
    assert rejected_by(pem(make_csr(key=RSA1024)), "R3")


def test_weak_hash_rejected():
    assert rejected_by(pem(make_csr(hash_alg=hashes.SHA224())), "R4")


def test_wrong_org_rejected():
    assert rejected_by(pem(make_csr(org="Evil Corp")), "R5")


def test_ca_true_rejected():
    assert rejected_by(pem(make_csr(ca=True)), "R6")


def test_missing_san_rejected():
    assert rejected_by(pem(make_csr(san=None)), "R7")


def test_wildcard_rejected():
    assert rejected_by(pem(make_csr(cn="*.example.local", san=["*.example.local"])), "R7")


def test_foreign_domain_rejected():
    assert rejected_by(pem(make_csr(cn="evil.com", san=["evil.com"])), "R7")


def test_ip_san_rejected():
    ip = x509.IPAddress(ipaddress.ip_address("10.0.0.1"))
    assert rejected_by(pem(make_csr(san=["app.example.local", ip])), "R7")


def test_cn_not_in_san_rejected():
    assert rejected_by(pem(make_csr(cn="a.example.local", san=["b.example.local"])), "R7")