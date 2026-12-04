import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from ca_core import issue_certificate
from crl import CRL_LIFETIME, REFRESH_BEFORE, CRLManager
from registry import Registry
from test_ca_core import CA_CERT, CA_KEY
from test_csr_policy import make_csr, pem


class Clock:
    def __init__(self):
        self.t = time.time()

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def setup(tmp_path):
    db = str(tmp_path / "crl.db")
    registry = Registry(db)
    clock = Clock()
    return registry, CRLManager(CA_KEY, CA_CERT, registry, db, clock=clock), clock


def issue(registry):
    cert = issue_certificate(pem(make_csr()), CA_KEY, CA_CERT)
    return registry.add(cert), cert


def load(der):
    return x509.load_der_x509_crl(der)


def test_empty_crl_is_valid_and_signed(tmp_path):
    registry, mgr, clock = setup(tmp_path)
    crl = load(mgr.current_der())
    assert crl.is_signature_valid(CA_CERT.public_key())
    assert crl.issuer == CA_CERT.subject
    assert len(list(crl)) == 0


def test_revoked_certificate_is_listed_with_reason(tmp_path):
    registry, mgr, clock = setup(tmp_path)
    serial1, cert1 = issue(registry)
    serial2, cert2 = issue(registry)
    registry.revoke(serial1, "key_compromise")
    crl = load(mgr.current_der())
    entry = crl.get_revoked_certificate_by_serial_number(cert1.serial_number)
    assert entry is not None
    reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason == x509.ReasonFlags.key_compromise
    assert crl.get_revoked_certificate_by_serial_number(cert2.serial_number) is None


def test_unspecified_reason_is_omitted(tmp_path):
    registry, mgr, clock = setup(tmp_path)
    serial, cert = issue(registry)
    registry.revoke(serial)
    entry = load(mgr.current_der()).get_revoked_certificate_by_serial_number(cert.serial_number)
    assert entry is not None
    with pytest.raises(x509.ExtensionNotFound):
        entry.extensions.get_extension_for_class(x509.CRLReason)


def test_crl_number_dates_and_authority_key_id(tmp_path):
    registry, mgr, clock = setup(tmp_path)
    crl = load(mgr.current_der())
    assert crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 1
    assert crl.next_update_utc - crl.last_update_utc == CRL_LIFETIME
    crl.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)


def test_crl_is_cached_until_new_revocation(tmp_path):
    registry, mgr, clock = setup(tmp_path)
    serial, cert = issue(registry)
    first = mgr.current_der()
    assert mgr.current_der() == first                  # ничего не менялось: тот же CRL
    registry.revoke(serial, "key_compromise")
    second = mgr.current_der()
    assert second != first
    crl = load(second)
    assert crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 2
    assert crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None


def test_crl_is_refreshed_before_expiry(tmp_path):
    registry, mgr, clock = setup(tmp_path)
    first = mgr.current_der()
    clock.advance(3600)                                # час спустя: ещё свежий
    assert mgr.current_der() == first
    clock.advance(CRL_LIFETIME.total_seconds() - REFRESH_BEFORE.total_seconds())
    refreshed = mgr.current_der()                      # подошёл срок обновления
    assert refreshed != first
    assert load(refreshed).extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 2


def test_crl_signature_fails_with_foreign_key(tmp_path):
    registry, mgr, clock = setup(tmp_path)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert not load(mgr.current_der()).is_signature_valid(other.public_key())