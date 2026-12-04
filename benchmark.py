"""Замеры времени основных операций прототипа.

Работает без сети и без сервера, на временной базе и отдельном тестовом УЦ
(ключ УЦ 4096 бит, как в боевой настройке). Результаты пишутся в CSV для графиков.
"""
import csv
import datetime
import platform
import secrets
import statistics
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pyotp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from audit import AuditLog
from auth import hash_password, verify_password, verify_totp
from ca_core import issue_certificate
from ca_service import CAService
from crl import build_crl
from csr_policy import validate_csr
from registry import Registry


def make_ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Benchmark Root CA"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_csr(i):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    host = f"host{i}.example.local"
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
            x509.NameAttribute(NameOID.COMMON_NAME, host),
        ]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def measure(fn, n):
    times = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000)
    return times


def summarize(times):
    ordered = sorted(times)
    return (statistics.mean(times), statistics.median(times),
            ordered[int(0.95 * (len(ordered) - 1))], ordered[-1])


def main():
    out_dir = Path(".")
    print("Python", sys.version.split()[0], "|", platform.platform())
    print("Подготовка: генерация тестового УЦ (4096 бит) и запросов...")
    ca_key, ca_cert = make_ca()
    csrs = [make_csr(i) for i in range(5)]

    tmp = Path(tempfile.mkdtemp())
    db = str(tmp / "bench.db")
    registry = Registry(db)
    service = CAService(ca_key, ca_cert, registry, crl_url="http://127.0.0.1:8000/crl")
    audit = AuditLog(db)

    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    counter = [0]
    stored_hash = hash_password("correct horse battery")

    def next_csr():
        counter[0] += 1
        return csrs[counter[0] % len(csrs)]

    revoke_serials = []

    def enroll_for_revoke():
        cert = service.enroll(next_csr())
        revoke_serials.append(format(cert.serial_number, "x"))

    results = []

    def run(name, fn, n):
        times = measure(fn, n)
        mean, median, p95, mx = summarize(times)
        results.append((name, n, mean, median, p95, mx))
        print(f"  {name:<62} {mean:8.2f} {median:8.2f} {p95:8.2f} {mx:8.2f}")

    print(f"\n{'Операция':<64} {'среднее':>8} {'медиана':>8} {'p95':>8} {'макс':>8}  (мс)")
    csr0 = csrs[0]
    run("Проверка CSR по политике (validate_csr)", lambda: validate_csr(csr0), 200)
    run("Выпуск сертификата (проверка + подпись ключом УЦ 4096)",
        lambda: issue_certificate(next_csr(), ca_key, ca_cert), 50)
    run("Выпуск с записью в реестр (enroll)", lambda: service.enroll(next_csr()), 50)
    for _ in range(50):
        enroll_for_revoke()
    it = iter(revoke_serials)
    run("Отзыв сертификата (запись в реестр)", lambda: service.revoke(next(it), "key_compromise"), 50)
    run("Запись в журнал аудита (с цепочкой хешей)",
        lambda: audit.record("admin", "enroll", "abc", "ok", "csr_sha256=0", "127.0.0.1"), 100)
    run("Хеширование пароля (scrypt)", lambda: hash_password("correct horse battery"), 10)
    run("Проверка пароля (scrypt)", lambda: verify_password("correct horse battery", stored_hash), 10)
    code = totp.now()
    run("Проверка кода TOTP", lambda: verify_totp(secret, code, 0, time.time()), 300)

    with open(out_dir / "benchmark_results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["operation", "n", "mean_ms", "median_ms", "p95_ms", "max_ms"])
        for row in results:
            w.writerow([row[0], row[1]] + [f"{v:.3f}" for v in row[2:]])

    # ---- Рост CRL с числом отозванных сертификатов ----
    print(f"\n{'Отозвано':>10} {'сборка и подпись CRL, мс':>26} {'размер DER, байт':>18}")
    crl_rows = []
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    for size in (10, 100, 1000):
        revoked = [{"serial": format(secrets.randbits(159), "x"),
                    "revoked_at": now.isoformat(), "revocation_reason": "key_compromise"}
                   for _ in range(size)]
        times, der_len = [], 0
        for _ in range(5):
            t0 = time.perf_counter()
            der = build_crl(ca_key, ca_cert, revoked, 1, now).public_bytes(
                serialization.Encoding.DER)
            times.append((time.perf_counter() - t0) * 1000)
            der_len = len(der)
        crl_rows.append((size, statistics.mean(times), der_len))
        print(f"{size:>10} {statistics.mean(times):>26.1f} {der_len:>18}")
    with open(out_dir / "benchmark_crl_size.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["revoked", "build_ms", "der_bytes"])
        for size, ms, length in crl_rows:
            w.writerow([size, f"{ms:.2f}", length])

    # ---- Параллельная нагрузка: выпуск сертификатов в несколько потоков ----
    print(f"\n{'Потоков':>8} {'сертификатов/с':>16} {'средняя задержка, мс':>22}")
    conc_rows = []
    per_thread = 10
    for threads in (1, 2, 4, 8):
        latencies = []

        def worker(_):
            local = []
            for _ in range(per_thread):
                t0 = time.perf_counter()
                service.enroll(next_csr())
                local.append((time.perf_counter() - t0) * 1000)
            return local

        t_start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=threads) as pool:
            for part in pool.map(worker, range(threads)):
                latencies.extend(part)
        wall = time.perf_counter() - t_start
        throughput = threads * per_thread / wall
        conc_rows.append((threads, throughput, statistics.mean(latencies)))
        print(f"{threads:>8} {throughput:>16.1f} {statistics.mean(latencies):>22.1f}")
    with open(out_dir / "benchmark_concurrency.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["threads", "certs_per_s", "mean_latency_ms"])
        for threads, tput, lat in conc_rows:
            w.writerow([threads, f"{tput:.2f}", f"{lat:.2f}"])

    print("\nГотово: benchmark_results.csv, benchmark_crl_size.csv, benchmark_concurrency.csv")


if __name__ == "__main__":
    main()