import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from ca_core import CSRRejected
from ca_service import CAService, Conflict, NotFound, ServiceError
from registry import Registry, serial_to_hex
from test_ca_core import CA_CERT, CA_KEY
from test_csr_policy import make_csr, pem


def make_service(tmp_path):
    return CAService(CA_KEY, CA_CERT, Registry(str(tmp_path / "svc.db")))


def other_key_csr(**kw):
    """CSR с теми же именами, но с другим ключом (перевыпуск со сменой ключа)."""
    return pem(make_csr(key=ec.generate_private_key(ec.SECP256R1()), **kw))


def test_enroll_registers_certificate(tmp_path):
    svc = make_service(tmp_path)
    cert = svc.enroll(pem(make_csr()))
    rec = svc.get(serial_to_hex(cert.serial_number))
    assert rec["status"] == "active"
    assert "pem" not in rec


def test_enroll_bad_csr_not_registered(tmp_path):
    svc = make_service(tmp_path)
    with pytest.raises(CSRRejected):
        svc.enroll(pem(make_csr(ca=True)))
    assert svc.list() == []


def test_ca_cert_pem(tmp_path):
    assert make_service(tmp_path).ca_cert_pem().startswith(b"-----BEGIN CERTIFICATE-----")


def test_reenroll_ok_marks_old_as_replaced(tmp_path):
    svc = make_service(tmp_path)
    old = svc.enroll(pem(make_csr()))
    old_serial = serial_to_hex(old.serial_number)
    new = svc.reenroll(other_key_csr(), old_serial)
    new_serial = serial_to_hex(new.serial_number)
    assert new_serial != old_serial
    assert svc.get(old_serial)["replaced_by"] == new_serial
    assert svc.get(new_serial)["status"] == "active"


def test_reenroll_name_mismatch_rejected(tmp_path):
    svc = make_service(tmp_path)
    old = svc.enroll(pem(make_csr()))
    other = other_key_csr(cn="other.example.local", san=["other.example.local"])
    with pytest.raises(Conflict):
        svc.reenroll(other, serial_to_hex(old.serial_number))


def test_reenroll_unknown_rejected(tmp_path):
    svc = make_service(tmp_path)
    with pytest.raises(NotFound):
        svc.reenroll(pem(make_csr()), "abc123")


def test_reenroll_revoked_rejected(tmp_path):
    svc = make_service(tmp_path)
    serial = serial_to_hex(svc.enroll(pem(make_csr())).serial_number)
    svc.revoke(serial, "key_compromise")
    with pytest.raises(Conflict):
        svc.reenroll(other_key_csr(), serial)


def test_reenroll_twice_rejected(tmp_path):
    svc = make_service(tmp_path)
    serial = serial_to_hex(svc.enroll(pem(make_csr())).serial_number)
    svc.reenroll(other_key_csr(), serial)
    with pytest.raises(Conflict):
        svc.reenroll(other_key_csr(), serial)


def test_reenroll_bad_csr_rejected(tmp_path):
    svc = make_service(tmp_path)
    serial = serial_to_hex(svc.enroll(pem(make_csr())).serial_number)
    with pytest.raises(CSRRejected):
        svc.reenroll(pem(make_csr(ca=True)), serial)


def test_revoke_flow(tmp_path):
    svc = make_service(tmp_path)
    serial = serial_to_hex(svc.enroll(pem(make_csr())).serial_number)
    svc.revoke(serial, "key_compromise")
    assert svc.get(serial)["status"] == "revoked"
    with pytest.raises(Conflict):
        svc.revoke(serial)


def test_revoke_unknown_and_bad_reason(tmp_path):
    svc = make_service(tmp_path)
    with pytest.raises(NotFound):
        svc.revoke("abc123")
    serial = serial_to_hex(svc.enroll(pem(make_csr())).serial_number)
    with pytest.raises(ServiceError):
        svc.revoke(serial, "because_i_said_so")


def test_list_filter_and_bad_status(tmp_path):
    svc = make_service(tmp_path)
    s1 = serial_to_hex(svc.enroll(pem(make_csr())).serial_number)
    svc.enroll(pem(make_csr()))
    svc.revoke(s1)
    assert len(svc.list()) == 2
    assert len(svc.list("revoked")) == 1
    with pytest.raises(ServiceError):
        svc.list("hacked")