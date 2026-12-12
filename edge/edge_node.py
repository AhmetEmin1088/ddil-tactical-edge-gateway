"""
Tactical Edge Node with SQLite WAL Store-and-Forward Queue (Phase 3).

Architecture:
- Producer Thread: Generates tactical telemetry on a fixed interval and persists
  every event durably to local SQLite (status=PENDING). Never blocks on network.
- Sync Worker Thread: Reads PENDING events in order, stamps a fresh sent_at
  timestamp (preserving original captured_at), signs with local Ed25519 private
  key, and delivers over HTTPS with exponential backoff + jitter.
"""

import base64
import hashlib
import json
import os
import random
import sqlite3
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical_bytes(obj: dict) -> bytes:
    """Deterministic JSON byte representation for signing and SHA-256 hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def init_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS telemetry_queue (
            event_id TEXT PRIMARY KEY,
            sequence_num INTEGER NOT NULL,
            captured_at TEXT NOT NULL,
            telemetry_json TEXT NOT NULL,
            telemetry_sha256 TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            attempts INTEGER NOT NULL DEFAULT 0,
            synced_at TEXT
        )
        """
    )
    conn.commit()
    return conn


def main() -> None:
    device_id = os.environ["DEVICE_ID"]
    endpoint = os.environ["TELEMETRY_ENDPOINT"]
    key_path = Path(os.environ["PRIVATE_KEY_PATH"])
    db_path = Path(os.environ.get("DB_PATH", "/data/edge_queue.db"))
    manifest_path = Path(os.environ.get("MANIFEST_PATH", "/out/edge_manifest.json"))
    run_id = os.environ.get("RUN_ID", f"ddil-{uuid.uuid4().hex[:8]}")
    total_events = int(os.environ.get("TOTAL_EVENTS", "20"))
    produce_interval = float(os.environ.get("PRODUCE_INTERVAL_SEC", "2.0"))

    private_key: Ed25519PrivateKey = serialization.load_pem_private_key(
        key_path.read_bytes(), password=None
    )

    if db_path.exists():
        db_path.unlink()
    conn = init_db(db_path)
    db_lock = threading.Lock()
    producer_done = threading.Event()
    stats = {"max_queue_depth": 0, "total_http_attempts": 0, "failed_attempts": 0}

    def pending_count() -> int:
        with db_lock:
            row = conn.execute("SELECT COUNT(*) FROM telemetry_queue WHERE status = 'PENDING'").fetchone()
            return int(row[0])

    def producer_loop() -> None:
        for seq in range(1, total_events + 1):
            event_id = f"{run_id}-seq{seq:02d}-{uuid.uuid4().hex[:6]}"
            captured_at = datetime.now(timezone.utc).isoformat()
            telemetry = {
                "run_id": run_id,
                "lat": round(38.9072 + seq * 0.0001, 4),
                "lon": round(-77.0369 - seq * 0.0001, 4),
                "battery_pct": max(10, 100 - seq),
                "temp_c": round(21.5 + (seq % 5) * 0.4, 1),
            }
            tel_json = canonical_bytes(telemetry).decode("utf-8")
            tel_sha = hashlib.sha256(tel_json.encode("utf-8")).hexdigest()

            with db_lock:
                conn.execute(
                    """
                    INSERT INTO telemetry_queue
                        (event_id, sequence_num, captured_at, telemetry_json, telemetry_sha256)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (event_id, seq, captured_at, tel_json, tel_sha),
                )
                conn.commit()
                q_depth = int(
                    conn.execute("SELECT COUNT(*) FROM telemetry_queue WHERE status = 'PENDING'").fetchone()[0]
                )
                stats["max_queue_depth"] = max(stats["max_queue_depth"], q_depth)

            print(
                f"[SENSOR]  seq={seq:02d}/{total_events} buffered event_id={event_id} | local_pending={q_depth}",
                flush=True,
            )
            if seq < total_events:
                time.sleep(produce_interval)

        producer_done.set()
        print(f"[SENSOR]  Finished generating all {total_events} tactical telemetry events.", flush=True)

    def sync_worker_loop() -> None:
        backoff = 1.0
        max_backoff = 4.0

        while True:
            with db_lock:
                row = conn.execute(
                    """
                    SELECT event_id, sequence_num, captured_at, telemetry_json, attempts
                    FROM telemetry_queue
                    WHERE status = 'PENDING'
                    ORDER BY sequence_num ASC
                    LIMIT 1
                    """
                ).fetchone()

            if row is None:
                if producer_done.is_set():
                    break
                time.sleep(0.3)
                continue

            event_id, seq, captured_at, tel_json, prev_attempts = row
            payload = {
                "event_id": event_id,
                "device_id": device_id,
                "sequence_num": seq,
                "captured_at": captured_at,
                "sent_at": round(time.time(), 3),  # Fresh transmission timestamp for anti-replay
                "telemetry": json.loads(tel_json),
            }
            payload_bytes = canonical_bytes(payload)
            sig_b64 = base64.b64encode(private_key.sign(payload_bytes)).decode("ascii")

            stats["total_http_attempts"] += 1
            try:
                resp = requests.post(
                    endpoint,
                    data=payload_bytes,
                    headers={
                        "Content-Type": "application/json",
                        "X-Edge-Signature": sig_b64,
                    },
                    timeout=3.0,
                )
                if resp.status_code == 202:
                    synced_at = datetime.now(timezone.utc).isoformat()
                    with db_lock:
                        conn.execute(
                            """
                            UPDATE telemetry_queue
                            SET status = 'SYNCED', attempts = attempts + 1, synced_at = ?
                            WHERE event_id = ?
                            """,
                            (synced_at, event_id),
                        )
                        conn.commit()
                    backoff = 1.0  # Link healthy: reset backoff immediately
                    print(
                        f"[SYNC OK] seq={seq:02d} event_id={event_id} delivered (attempt #{prev_attempts + 1}) | remaining={pending_count()}",
                        flush=True,
                    )
                else:
                    raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:120]}")

            except Exception as exc:
                stats["failed_attempts"] += 1
                with db_lock:
                    conn.execute(
                        "UPDATE telemetry_queue SET attempts = attempts + 1 WHERE event_id = ?",
                        (event_id,),
                    )
                    conn.commit()
                sleep_sec = round(backoff + random.uniform(0.0, 0.4), 2)
                print(
                    f"[DDIL RETRY] seq={seq:02d} link down ({type(exc).__name__}) | queued={pending_count()} | backoff={sleep_sec}s",
                    flush=True,
                )
                time.sleep(sleep_sec)
                backoff = min(max_backoff, backoff * 2.0)

    print(f"=== Tactical Edge Node Started (device={device_id}, run_id={run_id}, total={total_events}) ===", flush=True)

    t_prod = threading.Thread(target=producer_loop, daemon=True)
    t_sync = threading.Thread(target=sync_worker_loop, daemon=True)
    t_prod.start()
    t_sync.start()
    t_prod.join()
    t_sync.join()

    # Export forensic manifest so the cloud auditor can verify 0% data loss & 100% integrity
    with db_lock:
        rows = conn.execute(
            """
            SELECT event_id, sequence_num, captured_at, telemetry_sha256, status, attempts, synced_at
            FROM telemetry_queue
            ORDER BY sequence_num ASC
            """
        ).fetchall()

    manifest = {
        "run_id": run_id,
        "device_id": device_id,
        "total_events": total_events,
        "max_queue_depth": stats["max_queue_depth"],
        "total_http_attempts": stats["total_http_attempts"],
        "failed_attempts": stats["failed_attempts"],
        "events": [
            {
                "event_id": r[0],
                "sequence_num": r[1],
                "captured_at": r[2],
                "telemetry_sha256": r[3],
                "status": r[4],
                "attempts": r[5],
                "synced_at": r[6],
            }
            for r in rows
        ],
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    print(
        f"\n=== EDGE SYNC COMPLETE: {len(rows)}/{total_events} SYNCED | "
        f"Max Blackout Backlog={stats['max_queue_depth']} | "
        f"Failed Link Retries={stats['failed_attempts']} ===",
        flush=True,
    )
    conn.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
