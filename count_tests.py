"""Сводка: сколько тестов в каждом файле (для таблицы в разделе 3.3)."""
import collections
import subprocess
import sys


def main():
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q"],
                         capture_output=True, text=True).stdout
    counts = collections.Counter(
        line.split("::")[0] for line in out.splitlines() if "::" in line)
    for name, n in sorted(counts.items()):
        print(f"{name:<22} {n:>3}")
    print(f"{'Всего':<22} {sum(counts.values()):>3}")


if __name__ == "__main__":
    main()