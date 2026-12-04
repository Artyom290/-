import time

import pyotp
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from auth import AdminStore
from test_ca_core import CA_CERT, CA_KEY
from test_csr_policy import make_csr, pem

PASSWORD = "test-password"          # пароль ключа УЦ
ADMIN_PASSWORD = "correct horse battery"
ADMIN_SECRET = pyotp.random_base32()
EST = "/.well-known/est"
HDR = {"Content-Type": "application/pkcs10"}


def otp(offset=0):
    return pyotp.TOTP(ADMIN_SECRET).generate_otp(int(time.time() // 30) + offset)


def login(client, offset=0, **override):
    payload = {"username": "alice", "password": ADMIN_PASSWORD, "otp": otp(offset)}
    payload.update(override)
    return client.post("/auth/login", json=payload)


@pytest.fixture
def raw_client(tmp_path, monkeypatch):
    """Клиент без входа: для проверки защиты."""
    key_path = tmp_path / "ca_key.pem"
    cert_path = tmp_path / "ca_cert.pem"
    key_path.write_bytes(CA_KEY.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.BestAvailableEncryption(PASSWORD.encode()),
    ))
    cert_path.write_bytes(CA_CERT.public_bytes(serialization.Encoding.PEM))
    db_path = str(tmp_path / "ca.db")
    monkeypatch.setenv("CA_KEY_PATH", str(key_path))
    monkeypatch.setenv("CA_CERT_PATH", str(cert_path))
    monkeypatch.setenv("CA_DB_PATH", db_path)
    monkeypatch.setenv("CA_KEY_PASSWORD", PASSWORD)
    AdminStore(db_path).create_admin("alice", ADMIN_PASSWORD, ADMIN_SECRET)
    from api import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def client(raw_client):
    """Клиент, уже вошедший как администратор."""
    r = login(raw_client)
    assert r.status_code == 200
    raw_client.headers["Authorization"] = "Bearer " + r.json()["access_token"]
    return raw_client


def enroll(client, csr_bytes=None):
    return client.post(f"{EST}/simpleenroll",
                       content=csr_bytes or pem(make_csr()), headers=HDR)


def serial_of(response):
    cert = x509.load_pem_x509_certificate(response.content)
    return format(cert.serial_number, "x")


# ---------- защита и вход ----------

def test_operations_require_login(raw_client):
    assert raw_client.get("/certificates").status_code == 401
    assert raw_client.get("/certificates/abc123").status_code == 401
    assert raw_client.post(f"{EST}/simpleenroll", content=pem(make_csr()),
                           headers=HDR).status_code == 401
    assert raw_client.post(f"{EST}/simplereenroll", params={"serial": "abc"},
                           content=pem(make_csr()), headers=HDR).status_code == 401
    assert raw_client.post("/certificates/abc123/revoke").status_code == 401


def test_cacerts_is_public(raw_client):
    r = raw_client.get(f"{EST}/cacerts")
    assert r.status_code == 200
    assert r.content.startswith(b"-----BEGIN CERTIFICATE-----")


def test_invalid_token_rejected(raw_client):
    r = raw_client.get("/certificates", headers={"Authorization": "Bearer abc"})
    assert r.status_code == 401


def test_login_wrong_password_returns_401(raw_client):
    assert login(raw_client, password="wrong password!!").status_code == 401


def test_login_wrong_otp_returns_401(raw_client):
    assert login(raw_client, otp="000000").status_code == 401


def test_login_without_otp_returns_422(raw_client):
    r = raw_client.post("/auth/login",
                        json={"username": "alice", "password": ADMIN_PASSWORD})
    assert r.status_code == 422


def test_login_code_cannot_be_replayed(raw_client):
    assert login(raw_client).status_code == 200
    assert login(raw_client).status_code == 401            # тот же код


def test_lockout_after_repeated_failures(raw_client):
    for _ in range(5):
        login(raw_client, password="wrong password!!")
    assert login(raw_client).status_code == 401            # верные данные, но блок


def test_logout_invalidates_token(client):
    assert client.get("/certificates").status_code == 200
    assert client.post("/auth/logout").status_code == 200
    assert client.get("/certificates").status_code == 401


# ---------- работа с сертификатами (уже после входа) ----------

def test_cacerts(client):
    r = client.get(f"{EST}/cacerts")
    assert r.status_code == 200
    assert r.content.startswith(b"-----BEGIN CERTIFICATE-----")


def test_enroll_ok(client):
    r = enroll(client)
    assert r.status_code == 200
    cert = x509.load_pem_x509_certificate(r.content)
    cert.verify_directly_issued_by(CA_CERT)


def test_enroll_bad_csr_returns_422(client):
    r = enroll(client, pem(make_csr(ca=True)))
    assert r.status_code == 422
    assert any(e.startswith("R6") for e in r.json()["detail"])


def test_enroll_garbage_returns_422(client):
    assert enroll(client, b"hello").status_code == 422


def test_enroll_oversized_returns_413(client):
    assert enroll(client, b"A" * 20000).status_code == 413


def test_list_and_get(client):
    serial = serial_of(enroll(client))
    items = client.get("/certificates").json()
    assert len(items) == 1 and "pem" not in items[0]
    r = client.get(f"/certificates/{serial}")
    assert r.status_code == 200 and r.json()["status"] == "active"
    assert client.get("/certificates/abc123").status_code == 404
    assert client.get("/certificates", params={"status": "hacked"}).status_code == 400


def test_revoke_flow(client):
    serial = serial_of(enroll(client))
    r = client.post(f"/certificates/{serial}/revoke", params={"reason": "key_compromise"})
    assert r.status_code == 200
    assert client.post(f"/certificates/{serial}/revoke").status_code == 409
    assert client.post("/certificates/abc123/revoke").status_code == 404
    other = serial_of(enroll(client))
    r = client.post(f"/certificates/{other}/revoke", params={"reason": "nope"})
    assert r.status_code == 400


def test_reenroll_flow(client):
    old = serial_of(enroll(client))
    new_csr = pem(make_csr(key=ec.generate_private_key(ec.SECP256R1())))
    r = client.post(f"{EST}/simplereenroll", params={"serial": old},
                    content=new_csr, headers=HDR)
    assert r.status_code == 200
    new = serial_of(r)
    assert new != old
    assert client.get(f"/certificates/{old}").json()["replaced_by"] == new
    again = client.post(f"{EST}/simplereenroll", params={"serial": old},
                        content=new_csr, headers=HDR)
    assert again.status_code == 409


def test_reenroll_name_mismatch_returns_409(client):
    old = serial_of(enroll(client))
    other = pem(make_csr(cn="other.example.local", san=["other.example.local"]))
    r = client.post(f"{EST}/simplereenroll", params={"serial": old},
                    content=other, headers=HDR)
    assert r.status_code == 409


# ---------- журнал аудита ----------

def audit_entries(client, limit=50):
    r = client.get("/audit", params={"limit": limit})
    assert r.status_code == 200
    return r.json()


def test_audit_requires_login(raw_client):
    assert raw_client.get("/audit").status_code == 401
    assert raw_client.get("/audit/verify").status_code == 401


def test_audit_records_login_and_enroll(client):
    serial = serial_of(enroll(client))
    entries = audit_entries(client)
    assert any(e["action"] == "login" and e["outcome"] == "ok" and e["actor"] == "alice"
               for e in entries)
    enrolled = [e for e in entries if e["action"] == "enroll" and e["outcome"] == "ok"]
    assert len(enrolled) == 1
    assert enrolled[0]["actor"] == "alice" and enrolled[0]["target"] == serial
    assert "csr_sha256=" in enrolled[0]["details"]


def test_audit_records_rejected_csr(client):
    enroll(client, pem(make_csr(ca=True)))
    rejected = [e for e in audit_entries(client)
                if e["action"] == "enroll" and e["outcome"] == "rejected"]
    assert len(rejected) == 1 and "R6" in rejected[0]["details"]


def test_audit_records_revoke(client):
    serial = serial_of(enroll(client))
    client.post(f"/certificates/{serial}/revoke", params={"reason": "key_compromise"})
    client.post(f"/certificates/{serial}/revoke")                # повторный отзыв: отказ
    revokes = [e for e in audit_entries(client) if e["action"] == "revoke"]
    assert sorted(e["outcome"] for e in revokes) == ["failed", "ok"]


def test_audit_records_failed_login_and_denied_access(raw_client):
    login(raw_client, password="wrong password!!")
    raw_client.get("/certificates")
    r = login(raw_client)
    raw_client.headers["Authorization"] = "Bearer " + r.json()["access_token"]
    actions = {(e["action"], e["outcome"]) for e in audit_entries(raw_client)}
    assert ("login", "failed") in actions
    assert ("access_denied", "denied") in actions


def test_audit_chain_verifies(client):
    enroll(client)
    enroll(client, b"hello")
    r = client.get("/audit/verify")
    assert r.status_code == 200
    assert r.json()["ok"] is True and r.json()["entries"] >= 3

# ---------- список отозванных сертификатов (CRL) ----------

def test_crl_is_public_and_signed(raw_client):
    r = raw_client.get("/crl")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pkix-crl"
    crl = x509.load_der_x509_crl(r.content)
    assert crl.is_signature_valid(CA_CERT.public_key())
    assert crl.issuer == CA_CERT.subject


def test_issued_certificate_points_to_crl(client):
    cert = x509.load_pem_x509_certificate(enroll(client).content)
    ext = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    assert ext[0].full_name[0].value.endswith("/crl")


def test_revocation_appears_in_crl(client):
    cert = x509.load_pem_x509_certificate(enroll(client).content)
    serial = format(cert.serial_number, "x")
    before = x509.load_der_x509_crl(client.get("/crl").content)
    assert before.get_revoked_certificate_by_serial_number(cert.serial_number) is None
    client.post(f"/certificates/{serial}/revoke", params={"reason": "key_compromise"})
    after = x509.load_der_x509_crl(client.get("/crl").content)
    entry = after.get_revoked_certificate_by_serial_number(cert.serial_number)
    assert entry is not None
    reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason == x509.ReasonFlags.key_compromise