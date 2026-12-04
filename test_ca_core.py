import datetime

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa

from ca_core import CSRRejected, issue_certificate
from test_csr_policy import make_csr, pem


def make_test_ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Test CA"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


CA_KEY, CA_CERT = make_test_ca()


def test_valid_csr_gets_certificate():
    csr = make_csr()
    cert = issue_certificate(pem(csr), CA_KEY, CA_CERT)
    cert.verify_directly_issued_by(CA_CERT)
    assert cert.issuer == CA_CERT.subject
    assert cert.subject == csr.subject
    assert cert.public_key().public_numbers() == csr.public_key().public_numbers()
    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert bc.ca is False
    life = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert life <= datetime.timedelta(days=90)


def test_bad_csr_is_rejected_and_no_certificate_issued():
    with pytest.raises(CSRRejected) as exc:
        issue_certificate(pem(make_csr(ca=True)), CA_KEY, CA_CERT)
    assert any(e.startswith("R6") for e in exc.value.errors)


def test_serial_numbers_are_unique():
    a = issue_certificate(pem(make_csr()), CA_KEY, CA_CERT)
    b = issue_certificate(pem(make_csr()), CA_KEY, CA_CERT)
    assert a.serial_number != b.serial_number


def test_ca_sets_key_usage_itself():
    # заявитель просит только digital_signature, а УЦ ставит свою политику
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
            x509.NameAttribute(NameOID.COMMON_NAME, "app.example.local"),
        ]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("app.example.local")]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256())
    )
    cert = issue_certificate(pem(csr), CA_KEY, CA_CERT)
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.digital_signature is True and ku.key_encipherment is True
    

def test_crl_distribution_point_added_when_url_given():
    cert = issue_certificate(pem(make_csr()), CA_KEY, CA_CERT,
                             crl_url="http://pki.example.local/crl")
    ext = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    assert ext[0].full_name[0].value == "http://pki.example.local/crl"


def test_no_crl_distribution_point_by_default():
    cert = issue_certificate(pem(make_csr()), CA_KEY, CA_CERT)
    with pytest.raises(x509.ExtensionNotFound):
        cert.extensions.get_extension_for_class(x509.CRLDistributionPoints)