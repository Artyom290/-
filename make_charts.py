"""Графики для главы 3 по данным замеров (benchmark_*.csv)."""
import csv
import textwrap

import matplotlib

matplotlib.use("Agg")           # рисуем в файл, окно не нужно
import matplotlib.pyplot as plt

BLUE, ORANGE, GRAY = "#2b6cb0", "#dd6b20", "#4a5568"


def read(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def chart_operations():
    rows = read("benchmark_results.csv")[::-1]          # сверху вниз, как в таблице
    names = [textwrap.fill(r["operation"], 34) for r in rows]
    mean = [float(r["mean_ms"]) for r in rows]
    p95 = [float(r["p95_ms"]) for r in rows]
    fig, ax = plt.subplots(figsize=(9, 5.2))
    bars = ax.barh(names, mean, color=BLUE, label="среднее")
    ax.scatter(p95, names, color=ORANGE, zorder=3, marker="D", s=28,
               label="95-й процентиль")
    ax.set_xscale("log")
    ax.set_xlabel("Время выполнения, мс (логарифмическая шкала)")
    ax.set_xlim(0.03, max(p95) * 4)
    for bar, value, tail in zip(bars, mean, p95):
        ax.text(max(value, tail) * 1.25, bar.get_y() + bar.get_height() / 2,
                f"{value:.2f}", va="center", fontsize=9, color=GRAY)
    ax.grid(axis="x", alpha=0.3)
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig("chart_operations.png", dpi=200)
    plt.close(fig)


def chart_crl():
    rows = read("benchmark_crl_size.csv")
    labels = [r["revoked"] for r in rows]
    ms = [float(r["build_ms"]) for r in rows]
    kb = [int(r["der_bytes"]) / 1024 for r in rows]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(9, 4))
    for ax, values, color, label in ((a1, ms, BLUE, "Сборка и подпись CRL, мс"),
                                     (a2, kb, ORANGE, "Размер CRL, КБ")):
        ax.bar(labels, values, color=color, width=0.55)
        ax.set_xlabel("Число отозванных сертификатов")
        ax.set_ylabel(label)
        ax.set_ylim(0, max(values) * 1.18)
        ax.grid(axis="y", alpha=0.3)
        for x, y in zip(labels, values):
            ax.text(x, y + max(values) * 0.02, f"{y:.1f}", ha="center",
                    fontsize=9, color=GRAY)
    fig.tight_layout()
    fig.savefig("chart_crl_size.png", dpi=200)
    plt.close(fig)


def chart_concurrency():
    rows = read("benchmark_concurrency.csv")
    threads = [r["threads"] for r in rows]
    tput = [float(r["certs_per_s"]) for r in rows]
    lat = [float(r["mean_latency_ms"]) for r in rows]
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(threads, tput, color=BLUE, width=0.55)
    ax.set_xlabel("Число параллельных потоков")
    ax.set_ylabel("Выпуск сертификатов, шт./с", color=BLUE)
    for x, y in zip(threads, tput):
        ax.text(x, y + 1.5, f"{y:.0f}", ha="center", fontsize=9, color=GRAY)
    ax2 = ax.twinx()
    ax2.plot(threads, lat, color=ORANGE, marker="o")
    ax2.set_ylabel("Средняя задержка, мс", color=ORANGE)
    ax.set_ylim(0, max(tput) * 1.2)
    ax2.set_ylim(0, max(lat) * 1.2)
    fig.tight_layout()
    fig.savefig("chart_concurrency.png", dpi=200)
    plt.close(fig)


if __name__ == "__main__":
    chart_operations()
    chart_crl()
    chart_concurrency()
    print("Готово: chart_operations.png, chart_crl_size.png, chart_concurrency.png")