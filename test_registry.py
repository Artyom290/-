import pytest

from ca_core import issue_certificate
from registry import Registry, RegistryError, _norm, serial_to_hex
from test_ca_core import CA_KEY, CA_CERT
from test_csr_policy import make_csr, pem


def new_cert():
    return issue_certificate(pem(make_csr()), CA_KEY, CA_CERT)


def make_registry(tmp_path):
    return Registry(str(tmp_path / "test.db"))


def test_add_and_get(tmp_path):
    reg = make_registry(tmp_path)
    cert = new_cert()
    serial = reg.add(cert)
    rec = reg.get(serial)
    assert rec["status"] == "active"
    assert rec["san"] == "app.example.local"
    assert "app.example.local" in rec["subject"]


def test_large_serial_roundtrip(tmp_path):
    reg = make_registry(tmp_path)
    cert = new_cert()
    serial = reg.add(cert)
    assert serial == serial_to_hex(cert.serial_number)
    assert int(reg.get(serial)["serial"], 16) == cert.serial_number


def test_duplicate_rejected(tmp_path):
    reg = make_registry(tmp_path)
    cert = new_cert()
    reg.add(cert)
    with pytest.raises(RegistryError):
        reg.add(cert)


def test_revoke(tmp_path):
    reg = make_registry(tmp_path)
    serial = reg.add(new_cert())
    reg.revoke(serial, "key_compromise")
    rec = reg.get(serial)
    assert rec["status"] == "revoked"
    assert rec["revocation_reason"] == "key_compromise"
    assert rec["revoked_at"] is not None


def test_revoke_twice_rejected(tmp_path):
    reg = make_registry(tmp_path)
    serial = reg.add(new_cert())
    reg.revoke(serial)
    with pytest.raises(RegistryError):
        reg.revoke(serial)


def test_revoke_unknown_rejected(tmp_path):
    reg = make_registry(tmp_path)
    with pytest.raises(RegistryError):
        reg.revoke("abc123")


def test_revoke_bad_reason_rejected(tmp_path):
    reg = make_registry(tmp_path)
    serial = reg.add(new_cert())
    with pytest.raises(RegistryError):
        reg.revoke(serial, "because_i_said_so")


def test_list_filter(tmp_path):
    reg = make_registry(tmp_path)
    s1 = reg.add(new_cert())
    reg.add(new_cert())
    reg.revoke(s1)
    assert len(reg.list()) == 2
    assert len(reg.list("active")) == 1
    assert len(reg.list("revoked")) == 1


def test_sql_injection_is_harmless(tmp_path):
    reg = make_registry(tmp_path)
    reg.add(new_cert())
    assert reg.get("x' OR '1'='1") is None
    with pytest.raises(RegistryError):
        reg.revoke("x'; DROP TABLE certificates; --")
    assert len(reg.list()) == 1  # таблица цела


def test_mark_replaced(tmp_path):
    reg = make_registry(tmp_path)
    old = reg.add(new_cert())
    new = reg.add(new_cert())
    reg.mark_replaced(old, new)
    assert reg.get(old)["replaced_by"] == new


def test_data_persists_between_sessions(tmp_path):
    path = str(tmp_path / "test.db")
    serial = Registry(path).add(new_cert())
    assert Registry(path).get(serial) is not None

def test_serial_normalization():
    assert _norm("0E7EB2") == "e7eb2"
    assert _norm("0E:7E:B2") == "e7eb2"
    assert _norm("0xE7EB2") == "e7eb2"
    assert _norm(" e7eb2 ") == "e7eb2"


def test_lookup_accepts_certutil_and_openssl_formats(tmp_path):
    reg = make_registry(tmp_path)
    serial = reg.add(new_cert())
    padded = serial.rjust(40, "0")
    colons = ":".join(padded[i:i + 2] for i in range(0, 40, 2)).upper()
    for form in (serial, padded, colons, "0x" + serial, serial.upper()):
        assert reg.get(form)["serial"] == serial