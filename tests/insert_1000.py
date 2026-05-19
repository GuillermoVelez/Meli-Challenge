#!/usr/bin/env python3
"""
Inserta 1000 registros a través de la API en batches de 50.

Distribución:
  800 → registros reales del dataset de entrenamiento (cybersecurity_intrusion_data.csv)
  100 → registros sintéticos normales
  100 → registros sintéticos anómalos (distribuidos entre todos los tipos)

Uso:
    python tests/insert_1000.py
    python tests/insert_1000.py --url http://localhost:8000/analyze
"""

import argparse
import csv
import json
import random
import time
import urllib.error
import urllib.request
from pathlib import Path

# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------

_ROOT    = Path(__file__).resolve().parents[1]
_CSV     = _ROOT / "modelo" / "cybersecurity_intrusion_data.csv"
_API_URL = "http://localhost:8000/analyze"
BATCH_SIZE = 50

# ---------------------------------------------------------------------------
# Columnas del CSV que van al payload de la API
# ---------------------------------------------------------------------------

_CSV_FIELDS = [
    "network_packet_size",
    "protocol_type",
    "login_attempts",
    "session_duration",
    "encryption_used",
    "ip_reputation_score",
    "failed_logins",
    "browser_type",
    "unusual_time_access",
]


def _cast(field: str, value: str):
    """Convierte cada columna del CSV al tipo Python correcto."""
    if value in ("", "None", "NaN", "nan"):
        return None
    if field in ("network_packet_size", "login_attempts",
                 "failed_logins", "unusual_time_access"):
        return int(float(value))
    if field in ("session_duration", "ip_reputation_score"):
        return float(value)
    return value   # str: protocol_type, encryption_used, browser_type


# ---------------------------------------------------------------------------
# Carga del dataset real
# ---------------------------------------------------------------------------

def load_dataset(n: int = 800) -> list[dict]:
    """Lee el CSV y devuelve n registros muestreados aleatoriamente."""
    rows = []
    with open(_CSV, newline="", encoding="utf-8", errors="ignore") as f:
        reader = csv.DictReader(f)
        for row in reader:
            record = {field: _cast(field, row[field]) for field in _CSV_FIELDS}
            rows.append(record)

    return random.sample(rows, min(n, len(rows)))


# ---------------------------------------------------------------------------
# Generadores sintéticos — normales
# ---------------------------------------------------------------------------

NORMAL_PROTOCOLS   = ["TCP", "HTTP", "HTTPS"]
NORMAL_BROWSERS    = ["Chrome", "Firefox", "Safari", "Edge"]
NORMAL_ENCRYPTIONS = ["AES", "TLS", "AES-256"]


def normal_record() -> dict:
    return {
        "network_packet_size": random.randint(100, 700),
        "protocol_type":       random.choice(NORMAL_PROTOCOLS),
        "login_attempts":      random.randint(1, 3),
        "session_duration":    round(random.uniform(60, 800), 2),
        "encryption_used":     random.choice(NORMAL_ENCRYPTIONS),
        "ip_reputation_score": round(random.uniform(0.65, 1.0), 4),
        "failed_logins":       random.randint(0, 1),
        "browser_type":        random.choice(NORMAL_BROWSERS),
        "unusual_time_access": 0,
    }


# ---------------------------------------------------------------------------
# Generadores sintéticos — anómalos por tipo
# ---------------------------------------------------------------------------

def _quality_null() -> dict:
    r = normal_record()
    r["ip_reputation_score"] = None
    r["failed_logins"]       = None
    return r

def _quality_out_of_range() -> dict:
    r = normal_record()
    r["ip_reputation_score"] = random.choice([15.0, -5.0, 999.0])
    r["failed_logins"]       = random.choice([-999, 500])
    return r

def _full_attack() -> dict:
    return {
        "network_packet_size": random.randint(900, 1500),
        "protocol_type":       "ICMP",
        "login_attempts":      random.randint(8, 15),
        "session_duration":    round(random.uniform(2500, 5000), 2),
        "encryption_used":     None,
        "ip_reputation_score": round(random.uniform(0.05, 0.20), 4),
        "failed_logins":       random.randint(6, 12),
        "browser_type":        "Unknown",
        "unusual_time_access": 1,
    }

def _brute_force() -> dict:
    r = normal_record()
    r["failed_logins"]       = random.randint(4, 9)
    r["login_attempts"]      = random.randint(6, 12)
    r["ip_reputation_score"] = round(random.uniform(0.05, 0.25), 4)
    return r

def _data_exfiltration() -> dict:
    r = normal_record()
    r["network_packet_size"] = random.randint(900, 1400)
    r["encryption_used"]     = None
    r["session_duration"]    = round(random.uniform(2400, 4500), 2)
    return r

def _session_hijacking_short() -> dict:
    r = normal_record()
    r["session_duration"]    = round(random.uniform(1, 40), 2)
    r["login_attempts"]      = random.randint(5, 10)
    r["failed_logins"]       = random.randint(4, 8)
    r["encryption_used"]     = None
    r["ip_reputation_score"] = round(random.uniform(0.05, 0.25), 4)
    return r

def _session_hijacking_long() -> dict:
    r = normal_record()
    r["session_duration"] = round(random.uniform(2400, 6000), 2)
    return r

def _protocol_abuse() -> dict:
    r = normal_record()
    r["protocol_type"]       = "ICMP"
    r["network_packet_size"] = random.randint(900, 1500)
    return r

def _ip_spoofing() -> dict:
    r = normal_record()
    r["ip_reputation_score"] = round(random.uniform(0.02, 0.20), 4)
    return r

def _user_agent_temporal() -> dict:
    r = normal_record()
    r["browser_type"]        = "Unknown"
    r["unusual_time_access"] = 1
    return r

def _ambiguous_model() -> dict:
    return {
        "network_packet_size": random.randint(500, 800),
        "protocol_type":       "UDP",
        "login_attempts":      random.randint(3, 5),
        "session_duration":    round(random.uniform(600, 1200), 2),
        "encryption_used":     "DES",
        "ip_reputation_score": round(random.uniform(0.40, 0.55), 4),
        "failed_logins":       random.randint(2, 3),
        "browser_type":        random.choice(NORMAL_BROWSERS),
        "unusual_time_access": random.randint(0, 1),
    }


# Distribución de los 100 anómalos sintéticos
_ANOMALY_GENERATORS = [
    (_quality_null,              9),
    (_quality_out_of_range,      9),
    (_full_attack,              15),
    (_brute_force,              12),
    (_data_exfiltration,        10),
    (_session_hijacking_short,   8),
    (_session_hijacking_long,    6),
    (_protocol_abuse,            8),
    (_ip_spoofing,               8),
    (_user_agent_temporal,       8),
    (_ambiguous_model,           7),
]  # suma = 100


# ---------------------------------------------------------------------------
# Construcción del pool de 1000 registros
# ---------------------------------------------------------------------------

def build_records() -> list[dict]:
    dataset   = load_dataset(800)
    normals   = [normal_record() for _ in range(100)]
    anomalies = []
    for fn, count in _ANOMALY_GENERATORS:
        anomalies.extend(fn() for _ in range(count))

    all_records = dataset + normals + anomalies
    random.shuffle(all_records)
    return all_records


# ---------------------------------------------------------------------------
# Envío de batch
# ---------------------------------------------------------------------------

def send_batch(url: str, batch: list, num: int, total: int) -> dict | None:
    payload = json.dumps({"logs": batch}).encode("utf-8")
    req     = urllib.request.Request(
        url, data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        t0 = time.time()
        with urllib.request.urlopen(req, timeout=60) as resp:
            ms     = round((time.time() - t0) * 1000)
            result = json.loads(resp.read())

        counts = {"BLOCK": 0, "ALERT": 0, "MONITOR": 0}
        for d in result.get("decisions", []):
            counts[d["action"]] = counts.get(d["action"], 0) + 1

        print(
            f"  [{num:02d}/{total}] {len(batch)} logs | {ms:5}ms |"
            f" BLOCK {counts['BLOCK']:3}  ALERT {counts['ALERT']:3}  MONITOR {counts['MONITOR']:3}"
        )
        return counts

    except urllib.error.URLError as e:
        print(f"  [{num:02d}/{total}] ERROR — {e.reason}")
        return None
    except Exception as e:
        print(f"  [{num:02d}/{total}] ERROR — {e}")
        return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=_API_URL)
    args = parser.parse_args()

    n_anomalies = sum(c for _, c in _ANOMALY_GENERATORS)

    print(f"\nIDS — Load Test")
    print(f"{'─' * 62}")
    print(f"  Dataset real    : 800  (cybersecurity_intrusion_data.csv)")
    print(f"  Sintéticos norm : 100")
    print(f"  Sintéticos anom : {n_anomalies}  (11 tipos de anomalías)")
    print(f"  Batch size      : {BATCH_SIZE}")
    print(f"  Endpoint        : {args.url}")
    print(f"{'─' * 62}\n")

    records       = build_records()
    batches       = [records[i: i + BATCH_SIZE] for i in range(0, len(records), BATCH_SIZE)]
    total_batches = len(batches)
    totals        = {"BLOCK": 0, "ALERT": 0, "MONITOR": 0}
    errors        = 0
    t_start       = time.time()

    for i, batch in enumerate(batches, 1):
        counts = send_batch(args.url, batch, i, total_batches)
        if counts:
            for k in totals:
                totals[k] += counts.get(k, 0)
        else:
            errors += 1

    elapsed   = round(time.time() - t_start)
    processed = len(records) - (errors * BATCH_SIZE)

    print(f"\n{'─' * 62}")
    print(f"  Tiempo total    : {elapsed}s")
    print(f"  Batches OK      : {total_batches - errors}/{total_batches}")
    print(f"  BLOCK           : {totals['BLOCK']:4}  ({totals['BLOCK'] / max(processed,1) * 100:.1f}%)")
    print(f"  ALERT           : {totals['ALERT']:4}  ({totals['ALERT'] / max(processed,1) * 100:.1f}%)")
    print(f"  MONITOR         : {totals['MONITOR']:4}  ({totals['MONITOR'] / max(processed,1) * 100:.1f}%)")
    print(f"{'─' * 62}")
    print(f"\nQueries de verificación en pgAdmin:")
    print(f"  SELECT action, COUNT(*) FROM intrusion_logs GROUP BY action ORDER BY count DESC;")
    print(f"  SELECT detection_source, COUNT(*) FROM intrusion_logs GROUP BY detection_source ORDER BY count DESC;")
    print()


if __name__ == "__main__":
    main()
