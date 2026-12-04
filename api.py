"""REST API управления жизненным циклом сертификатов.

Все операции с сертификатами требуют входа администратора:
пароль + одноразовый код TOTP (многофакторная аутентификация).
Открыт только эндпоинт cacerts (сертификат УЦ публичен по определению).
Все входы, отказы и изменения записываются в журнал аудита.
"""
import hashlib
import os
from contextlib import asynccontextmanager, contextmanager

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from audit import AuditLog
from auth import TOKEN_TTL_SECONDS, AdminStore, AuthError
from ca_core import CSRRejected, load_ca
from ca_service import CAService, ServiceError
from crl import CRLManager
from csr_policy import MAX_CSR_SIZE
from registry import Registry, serial_to_hex

EST = "/.well-known/est"
PEM_TYPE = "application/x-pem-file"


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Пароль ключа УЦ берём из переменной окружения и сразу убираем её из окружения
    password = os.environ.pop("CA_KEY_PASSWORD", None)
    if not password:
        raise RuntimeError("Не задан пароль ключа УЦ: переменная окружения CA_KEY_PASSWORD")
    ca_key, ca_cert = load_ca(
        os.environ.get("CA_KEY_PATH", "ca_key.pem"),
        os.environ.get("CA_CERT_PATH", "ca_cert.pem"),
        password.encode(),
    )
    db_path = os.environ.get("CA_DB_PATH", "ca.db")
    registry = Registry(db_path)
    crl_url = os.environ.get("CA_CRL_URL", "http://127.0.0.1:8000/crl")
    app.state.service = CAService(ca_key, ca_cert, registry, crl_url=crl_url)
    app.state.crl = CRLManager(ca_key, ca_cert, registry, db_path)
    app.state.auth = AdminStore(db_path)
    app.state.audit = AuditLog(db_path)
    yield


app = FastAPI(title="PKI Certificate Lifecycle API", version="0.3", lifespan=lifespan)
bearer = HTTPBearer(auto_error=False)


# ---------- Обработка ошибок ----------

@app.exception_handler(CSRRejected)
async def csr_rejected_handler(request: Request, exc: CSRRejected):
    return JSONResponse(status_code=422, content={"detail": exc.errors})


@app.exception_handler(ServiceError)
async def service_error_handler(request: Request, exc: ServiceError):
    return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})


@app.exception_handler(AuthError)
async def auth_error_handler(request: Request, exc: AuthError):
    return JSONResponse(status_code=401, content={"detail": str(exc)},
                        headers={"WWW-Authenticate": "Bearer"})


# ---------- Вспомогательное ----------

def _service(request: Request) -> CAService:
    return request.app.state.service


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "-"


def require_admin(request: Request,
                  creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    """Пропускает только запросы с действительным токеном администратора."""
    username = None
    if creds is not None:
        username = request.app.state.auth.verify_token(creds.credentials)
    if username is None:
        request.app.state.audit.record("-", "access_denied", request.url.path,
                                       "denied", "", _client_ip(request))
        raise AuthError("требуется вход администратора")
    return username


@contextmanager
def audited(request: Request, actor: str, action: str, target: str = "-", details: str = ""):
    """Записывает в журнал результат операции: успех, отказ или ошибку."""
    audit = request.app.state.audit
    ip = _client_ip(request)
    event = {"target": target, "details": details}
    try:
        yield event
    except CSRRejected as e:
        audit.record(actor, action, event["target"], "rejected",
                     f"{event['details']} {'; '.join(e.errors)}".strip(), ip)
        raise
    except (ServiceError, HTTPException) as e:
        reason = e.detail if isinstance(e, HTTPException) else str(e)
        audit.record(actor, action, event["target"], "failed",
                     f"{event['details']} {reason}".strip(), ip)
        raise
    except Exception as e:
        audit.record(actor, action, event["target"], "error", type(e).__name__, ip)
        raise
    else:
        audit.record(actor, action, event["target"], "ok", event["details"], ip)


async def _read_csr(request: Request) -> bytes:
    # Слишком большой запрос отбрасываем до чтения тела, если клиент указал длину
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_CSR_SIZE:
        raise HTTPException(status_code=413, detail="запрос слишком большой")
    data = await request.body()
    if len(data) > MAX_CSR_SIZE:
        raise HTTPException(status_code=413, detail="запрос слишком большой")
    return data


def _csr_fingerprint(data: bytes) -> str:
    return "csr_sha256=" + hashlib.sha256(data).hexdigest()[:16]


def _cert_response(cert: x509.Certificate) -> Response:
    return Response(content=cert.public_bytes(serialization.Encoding.PEM),
                    media_type=PEM_TYPE)



# ---------- Вход администратора ----------

class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    otp: str = Field(max_length=8)


@app.post("/auth/login")
def login(request: Request, body: LoginRequest):
    """Вход: нужны пароль И одноразовый код. Возвращает токен сессии."""
    audit = request.app.state.audit
    ip = _client_ip(request)
    try:
        token = request.app.state.auth.login(body.username, body.password, body.otp)
    except AuthError:
        audit.record(body.username, "login", "-", "failed", "", ip)
        raise
    audit.record(body.username, "login", "-", "ok", "", ip)
    return {"access_token": token, "token_type": "bearer",
            "expires_in": TOKEN_TTL_SECONDS}


@app.post("/auth/logout")
def logout(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if creds is not None:
        username = request.app.state.auth.verify_token(creds.credentials)
        request.app.state.auth.logout(creds.credentials)
        if username:
            request.app.state.audit.record(username, "logout", "-", "ok", "",
                                           _client_ip(request))
    return {"status": "ok"}


# ---------- Эндпоинты по логике EST (RFC 7030) ----------

@app.get(f"{EST}/cacerts")
def cacerts(request: Request):
    """Сертификат УЦ (EST, раздел 4.1). Публичный."""
    return Response(content=_service(request).ca_cert_pem(), media_type=PEM_TYPE)


@app.get("/crl")
def crl(request: Request):
    """Список отозванных сертификатов (CRL), подписанный УЦ. Публичный."""
    return Response(content=request.app.state.crl.current_der(),
                    media_type="application/pkix-crl")


@app.post(f"{EST}/simpleenroll")
async def simpleenroll(request: Request, admin: str = Depends(require_admin)):
    """Первичный выпуск сертификата по CSR (EST, раздел 4.2.1)."""
    with audited(request, admin, "enroll") as ev:
        data = await _read_csr(request)
        ev["details"] = _csr_fingerprint(data)
        cert = _service(request).enroll(data)
        ev["target"] = serial_to_hex(cert.serial_number)
    return _cert_response(cert)


@app.post(f"{EST}/simplereenroll")
async def simplereenroll(request: Request, serial: str,
                         admin: str = Depends(require_admin)):
    """Перевыпуск сертификата (EST, раздел 4.2.2); serial указывает прежний сертификат."""
    with audited(request, admin, "reenroll", target=serial.strip().lower()) as ev:
        data = await _read_csr(request)
        ev["details"] = _csr_fingerprint(data)
        cert = _service(request).reenroll(data, serial)
        ev["details"] += " new=" + serial_to_hex(cert.serial_number)
    return _cert_response(cert)


# ---------- Управление сертификатами (вне EST) ----------

@app.get("/certificates", dependencies=[Depends(require_admin)])
def list_certificates(request: Request, status: str | None = None):
    return _service(request).list(status)


@app.get("/certificates/{serial}", dependencies=[Depends(require_admin)])
def get_certificate(request: Request, serial: str):
    return _service(request).get(serial)


@app.post("/certificates/{serial}/revoke")
def revoke_certificate(request: Request, serial: str, reason: str = "unspecified",
                       admin: str = Depends(require_admin)):
    with audited(request, admin, "revoke", target=serial.strip().lower(),
                 details=f"reason={reason}"):
        _service(request).revoke(serial, reason)
    return {"serial": serial.strip().lower(), "status": "revoked", "reason": reason}


# ---------- Журнал аудита ----------

@app.get("/audit", dependencies=[Depends(require_admin)])
def read_audit(request: Request, limit: int = 100):
    """Последние записи журнала, новые первыми."""
    return request.app.state.audit.entries(max(1, min(limit, 500)))


@app.get("/audit/verify", dependencies=[Depends(require_admin)])
def verify_audit(request: Request):
    """Проверка целостности цепочки хешей журнала."""
    ok, count, broken = request.app.state.audit.verify()
    return {"ok": ok, "entries": count, "first_broken_id": broken}