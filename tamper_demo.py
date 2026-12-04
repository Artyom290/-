"""Демонстрация: подмена записи журнала на КОПИИ базы обнаруживается проверкой цепочки."""
import shutil
import sqlite3

from audit import AuditLog

shutil.copy("ca.db", "tamper_test.db")
log = AuditLog("tamper_test.db")
print("До подмены:", log.verify())

conn = sqlite3.connect("tamper_test.db")
conn.execute("DROP TRIGGER audit_no_update")        # атакующий снимает защитный триггер
conn.execute("UPDATE audit_log SET actor = 'ghost' WHERE id = 1")   # и «заметает следы»
conn.commit()
conn.close()

print("После подмены записи №1 (целостна, записей до разрыва, номер испорченной):")
print(log.verify())