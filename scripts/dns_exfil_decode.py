"""
Декодирование base32-поддоменов из DNS-эксфильтрации.
MITRE ATT&CK T1048.003 / T1071.004

Полная версия: декодирует КАЖДЫЙ поддомен в порядке появления
и склеивает результат (т.к. атакующий передавал данные ЧАНКАМИ
разной длины — не только 40-символьные).
"""
import sys
import math
import base64
import re
from collections import Counter
from datetime import datetime
from scapy.all import rdpcap, DNS

PCAP = r"C:\Users\nurla\infected_capture.pcap"
TARGET_DOMAIN = "exfil.attacker-domain.xyz"

pkts = rdpcap(PCAP)
print(f"[+] Загружено {len(pkts)} пакетов")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    total = len(s)
    return -sum((x / total) * math.log2(x / total) for x in c.values())


# 1) Собрать все DNS-запросы к target domain
dns_q = []
for p in pkts:
    if DNS in p and p[DNS].qd is not None:
        try:
            qname = p[DNS].qd.qname.decode(errors="replace").rstrip(".")
        except Exception:
            continue
        if qname.endswith(TARGET_DOMAIN):
            dns_q.append((float(p.time), qname))

print(f"[+] Найдено DNS-запросов к {TARGET_DOMAIN}: {len(dns_q)}")

# 2) Извлечь левый поддомен
subs = [(t, q.split(".")[0]) for t, q in dns_q]
print(f"[+] Распределение длин: {dict(Counter(len(s) for _, s in subs))}")

# 3) Убрать дубликаты retry-ов, сохранив порядок первого появления
seen = set()
unique_in_order = []
for t, s in subs:
    if s not in seen:
        seen.add(s)
        unique_in_order.append((t, s, len(s), shannon_entropy(s)))

print(f"[+] Уникальных поддоменов (после де-дупликации retry): {len(unique_in_order)}")
for i, (t, s, l, e) in enumerate(unique_in_order, 1):
    print(f"    #{i:02d}  t={t:.2f}  len={l:3d}  entropy={e:.2f}  {s}")


# 4) Декодируем КАЖДЫЙ чанк отдельно (base32, lowercase, без padding)
def decode_b32_chunk(s: str) -> tuple[bool, str]:
    """RFC 4648 base32, алфавит A-Z 2-7. Учитываем регистр."""
    s_up = s.upper()
    rem = len(s_up) % 8
    padded = s_up + ("=" * ((8 - rem) % 8))
    try:
        decoded_bytes = base64.b32decode(padded)
        return True, decoded_bytes.decode("utf-8", errors="replace")
    except Exception:
        return False, ""


# Склеиваем по порядку появления
chunks_decoded = []
print("\n[+] Декодирование каждого чанка:")
for t, s, l, e in unique_in_order:
    ok, decoded = decode_b32_chunk(s)
    print(f"    [{('OK' if ok else 'ERR')}] len={l:3d} {s}")
    print(f"           -> {decoded!r}")
    if ok:
        chunks_decoded.append(decoded)

full_text = "".join(chunks_decoded)
print(f"\n[+] Полный восстановленный текст ({len(full_text)} символов, {len(full_text.encode('utf-8'))} байт UTF-8):")
print("-" * 78)
print(full_text)
print("-" * 78)


# 5) Классификация по типу конфиденциальности
def classify(text: str) -> dict:
    found = {
        "credentials": [],      # пары user:password
        "cloud_keys": [],       # AWS keys
        "ssh_keys": [],         # SSH public keys
        "file_paths": [],       # пути к файлам
        "pii": [],              # email / телефон
        "business_data": [],    # корпоративные данные
    }

    # credentials
    for m in re.finditer(r"([A-Za-z0-9_.\-]{3,32}):([^\s:\\]{4,64})", text):
        found["credentials"].append(f"{m.group(1)}:{m.group(2)}")

    # AWS keys (формат AKIA + 16)
    for m in re.finditer(r"AKIA[0-9A-Z]{16}", text):
        found["cloud_keys"].append(m.group(0))

    # SSH public keys
    for m in re.finditer(r"ssh-(rsa|ed25519|dss|ecdsa)\s+[A-Za-z0-9+/=]+", text):
        found["ssh_keys"].append(m.group(0)[:80])

    # File paths (UNC и обычные)
    for m in re.finditer(r"\\\\[A-Za-z0-9_.\-]+\\[^\s\r\n]{2,200}", text):
        found["file_paths"].append(m.group(0))

    # PII (email)
    for m in re.finditer(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", text):
        found["pii"].append(m.group(0))

    # business data markers
    for kw in ("salary", "HR", "customer_db", "invoice", "budget"):
        if kw.lower() in text.lower():
            found["business_data"].append(kw)

    return found


classification = classify(full_text)

# 6) Подсчёт объёмов
total_bytes = len(full_text.encode("utf-8"))

# 7) Записать итоговый отчёт
report_lines = []
P = report_lines.append
P("=" * 78)
P("ОТЧЁТ: ВОССТАНОВЛЕННЫЕ ДАННЫЕ ИЗ DNS-ЭКСФИЛЬТРАЦИИ")
P("=" * 78)
P(f"PCAP-файл:           {PCAP}")
P(f"Target домен:        {TARGET_DOMAIN}")
P(f"MITRE ATT&CK:        T1048.003 (Exfiltration Over Unencrypted Non-C2 Protocol)")
P(f"Дата анализа:        {datetime.now().isoformat()}")
P("")
P(f"Всего DNS-запросов к target domain:           {len(dns_q)}")
P(f"Уникальных поддоменов (после де-дуп):         {len(unique_in_order)}")
P(f"Подозрительных с длиной=40, entropy~4.1:     "
  f"{sum(1 for _, _, l, e in unique_in_order if l == 40 and e > 3.5)}")
P(f"Суммарная длина склеенной base32-строки:      "
  f"{sum(l for _, _, l, _ in unique_in_order)} символов")
P(f"Объём восстановленных данных:                 {total_bytes} байт UTF-8")
P(f"                                           =  {total_bytes/1024:.2f} КБ")
P("")
P("-" * 78)
P("ПОДОЗРИТЕЛЬНЫЕ ПОДДОМЕНЫ (в хронологическом порядке появления)")
P("-" * 78)
for i, (t, s, l, e) in enumerate(unique_in_order, 1):
    P(f"  #{i:02d}  t={t:.2f}  len={l:3d}  entropy={e:.2f}")
    P(f"        {s}")
P("")
P("-" * 78)
P("ВОССТАНОВЛЕННЫЙ ТЕКСТ (после base32-декодирования каждого чанка):")
P("-" * 78)
P(full_text)
P("")
P("-" * 78)
P("КЛАССИФИКАЦИЯ УТЁКШИХ ДАННЫХ ПО ТИПУ КОНФИДЕНЦИАЛЬНОСТИ")
P("(MITRE ATT&CK T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol)")
P("-" * 78)
category_names = {
    "credentials": "УЧЁТНЫЕ ДАННЫЕ (credentials)",
    "cloud_keys": "ОБЛАЧНЫЕ КЛЮЧИ (AWS / cloud keys)",
    "ssh_keys": "SSH-КЛЮЧИ",
    "file_paths": "ПУТИ К ФАЙЛАМ",
    "pii": "PII (персональные данные)",
    "business_data": "КОРПОРАТИВНЫЕ / BUSINESS ДАННЫЕ",
}
for cat, items in classification.items():
    P(f"\n[{category_names[cat]}] — найдено: {len(items)}")
    for it in items[:10]:
        P(f"   - {it}")
    if len(items) > 10:
        P(f"   ... и ещё {len(items)-10}")

P("")
P("-" * 78)
P("СВОДКА")
P("-" * 78)
P(f"Объём утёкших данных (UTF-8):                       {total_bytes} байт")
P(f"Учётных данных (credentials):                       {len(classification['credentials'])}")
P(f"Облачных ключей (AWS keys):                         {len(classification['cloud_keys'])}")
P(f"SSH-ключей:                                         {len(classification['ssh_keys'])}")
P(f"Путей к файлам с конфиденциальной информацией:      {len(classification['file_paths'])}")
P(f"PII (email):                                        {len(classification['pii'])}")
P(f"Корпоративных / business данных:                    {len(classification['business_data'])}")
P("")
P("КРИТИЧНОСТЬ: CRITICAL — активная эксфильтрация конфиденциальных данных через DNS")
P("")
P("РЕКОМЕНДАЦИИ:")
P("  1. Немедленно изолировать хост 192.168.1.100 от сети")
P("  2. Отозвать AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE и все производные")
P("  3. Сменить пароль admin:Passw0rd123! на всех сервисах")
P("  4. Заблокировать домен exfil.attacker-domain.xyz на корпоративных DNS-резолверах")
P("  5. Проверить сервер \\\\fileserver\\share\\HR на lateral movement")
P("  6. Провести форензику (memory dump, disk image) 192.168.1.100")

report_text = "\n".join(report_lines)
out_path = r"C:\Users\nurla\dns_exfil_decoded.txt"
with open(out_path, "w", encoding="utf-8") as f:
    f.write(report_text)

print(f"\n[+] Отчёт сохранён: {out_path}")
print(f"[+] Объём восстановленных данных: {total_bytes} байт UTF-8")

# Возврат лучших данных через stdout
print("\n===RESTORED_TEXT_BEGIN===")
print(full_text)
print("===RESTORED_TEXT_END===")
