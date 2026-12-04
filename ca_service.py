import datetime

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from ca_core import CSRRejected, _load_csr, issue_certificate
from csr_policy import validate_csr
from registry import REVOCATION_REASONS, Registry, RegistryError


class ServiceError(Exception):
    """Базовая ошибка сервиса; status_code пригодится API."""
    status_code = 400


class NotFound(ServiceError):
    status_code = 404


class Conflict(ServiceError):
    status_code = 409


def _public(rec: dict) -> dict:
    """Запись реестра без PEM-текста (для списков и просмотра)."""
    return {k: v for k, v in rec.items() if k != "pem"}


class CAService:
    """Операции жизненного цикла сертификата: выпуск, перевыпуск, отзыв, просмотр."""

    def __init__(self, ca_key, ca_cert, registry: Registry, crl_url: str | None = None):
        self.crl_url = crl_url
        self.ca_key = ca_key
        self.ca_cert = ca_cert
        self.registry = registry

    def ca_cert_pem(self) -> bytes:
        return self.ca_cert.public_bytes(serialization.Encoding.PEM)

    def enroll(self, csr_data: bytes) -> x509.Certificate:
        """Первичный выпуск (аналог EST simpleenroll)."""
        cert = issue_certificate(csr_data, self.ca_key, self.ca_cert, crl_url=self.crl_url)
        self.registry.add(cert)
        return cert

    def reenroll(self, csr_data: bytes, old_serial: str) -> x509.Certificate:
        """Перевыпуск (аналог EST simplereenroll): Subject и SAN не меняются."""
        old = self.registry.get(old_serial)
        if old is None:
            raise NotFound("сертификат не найден")
        if old["status"] != "active":
            raise Conflict("сертификат отозван, перевыпуск невозможен")
        if old["replaced_by"]:
            raise Conflict("сертификат уже был перевыпущен")
        expires = datetime.datetime.fromisoformat(old["not_after"])
        if expires <= datetime.datetime.now(datetime.timezone.utc):
            raise Conflict("срок действия сертификата истёк")

        errors = validate_csr(csr_data)
        if errors:
            raise CSRRejected(errors)
        csr = _load_csr(csr_data)
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        new_names = sorted(n.lower() for n in san.get_values_for_type(x509.DNSName))
        old_names = sorted(n.lower() for n in old["san"].split(",") if n)
        if csr.subject.rfc4514_string() != old["subject"] or new_names != old_names:
            raise Conflict("Subject и SAN при перевыпуске должны совпадать с прежними")

        # issue_certificate проверяет CSR ещё раз: выпуск не должен зависеть от вызывающего
        cert = issue_certificate(csr_data, self.ca_key, self.ca_cert, crl_url=self.crl_url)
        new_serial = self.registry.add(cert)
        self.registry.mark_replaced(old["serial"], new_serial)
        return cert

    def revoke(self, serial: str, reason: str = "unspecified") -> None:
        if reason not in REVOCATION_REASONS:
            raise ServiceError("недопустимая причина отзыва")
        rec = self.registry.get(serial)
        if rec is None:
            raise NotFound("сертификат не найден")
        if rec["status"] == "revoked":
            raise Conflict("сертификат уже отозван")
        try:
            self.registry.revoke(serial, reason)
        except RegistryError as e:
            raise Conflict(str(e))

    def get(self, serial: str) -> dict:
        rec = self.registry.get(serial)
        if rec is None:
            raise NotFound("сертификат не найден")
        return _public(rec)

    def list(self, status: str | None = None) -> list[dict]:
        if status not in (None, "active", "revoked"):
            raise ServiceError("status должен быть active или revoked")
        return [_public(r) for r in self.registry.list(status)]