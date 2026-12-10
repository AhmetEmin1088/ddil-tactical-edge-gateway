"""
Live End-to-End Zero Trust Security & Idempotency Test Suite (Phase 2).

Runs 6 live tests against the deployed AWS API Gateway -> Lambda -> SQS -> DynamoDB pipeline:
1. Valid Ed25519-signed telemetry accepted (202) and persisted in DynamoDB.
2. Exact duplicate event_id handled idempotently (no error, still exactly 1 row).
3. Unregistered/unknown edge device rejected (403).
4. Revoked/captured edge device with valid private key rejected (403 kill-switch).
5. Tampered GPS payload (1 digit altered after signing) rejected (401).
6. Replay attack (sent_at expired by 300s) rejected (401).
"""

import base64
import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_payload(private_key: Ed25519PrivateKey, payload: dict) -> str:
    sig = private_key.sign(canonical_bytes(payload))
    return base64.b64encode(sig).decode("ascii")


def load_key(device_id: str) -> Ed25519PrivateKey:
    pem = Path(f"keys/{device_id}.pem").read_bytes()
    return serialization.load_pem_private_key(pem, password=None)


def make_payload(device_id: str, event_id: str | None = None, sent_at: float | None = None, captured_minutes_ago: int = 15) -> dict:
    captured = datetime.now(timezone.utc) - timedelta(minutes=captured_minutes_ago)
    return {
        "event_id": event_id or f"evt-{uuid.uuid4().hex[:12]}",
        "device_id": device_id,
        "sequence_num": 1,
        "captured_at": captured.isoformat(),  # Simulates telemetry captured 15 min ago during blackout
        "sent_at": round(time.time() if sent_at is None else sent_at, 3),
        "telemetry": {
            "lat": 38.9072,
            "lon": -77.0369,
            "battery_pct": 87,
            "link_mode": "DDIL-RECOVERED",
        },
    }


def main() -> None:
    endpoint = os.environ["TELEMETRY_ENDPOINT"]
    store_table = os.environ["TELEMETRY_STORE_TABLE"]
    region = os.environ.get("AWS_REGION", "us-east-1")

    active_key = load_key("edge-alpha-01")
    revoked_key = load_key("edge-captured-02")
    rogue_key = Ed25519PrivateKey.generate()

    ddb = boto3.resource("dynamodb", region_name=region).Table(store_table)

    print("=== Phase 2: Running 6 Live Zero Trust Cloud Security Proofs ===\n")

    # Proof 1: Valid signed telemetry captured during an earlier blackout -> 202 + stored in DynamoDB
    valid_payload = make_payload("edge-alpha-01", captured_minutes_ago=15)
    sig = sign_payload(active_key, valid_payload)
    r1 = requests.post(endpoint, json=valid_payload, headers={"X-Edge-Signature": sig}, timeout=15)
    assert r1.status_code == 202, f"Expected 202, got {r1.status_code}: {r1.text}"

    # Poll DynamoDB up to 15s for SQS -> Processor Lambda delivery
    stored = None
    for _ in range(15):
        stored = ddb.get_item(Key={"event_id": valid_payload["event_id"]}).get("Item")
        if stored:
            break
        time.sleep(1)
    assert stored is not None, "Telemetry did not arrive in DynamoDB via SQS -> Processor Lambda!"
    assert stored["verified_ed25519"] is True
    print(f"  [PASS] Proof 1: Valid Ed25519-signed delayed blackout packet accepted (202) & stored in DynamoDB (event_id={valid_payload['event_id']})")

    # Proof 2: Duplicate delivery (Idempotency) -> accepted at edge, safely deduplicated in DynamoDB
    r2 = requests.post(endpoint, json=valid_payload, headers={"X-Edge-Signature": sig}, timeout=15)
    assert r2.status_code == 202, f"Expected 202 on retry, got {r2.status_code}"
    time.sleep(3)
    scan_matches = ddb.scan(
        FilterExpression="event_id = :eid",
        ExpressionAttributeValues={":eid": valid_payload["event_id"]},
    )["Count"]
    assert scan_matches == 1, f"Expected exactly 1 row, found {scan_matches}"
    print("  [PASS] Proof 2: Duplicate packet retry safely deduplicated (DynamoDB Conditional Write kept exactly 1 row)")

    # Proof 3: Unknown / unregistered edge device -> 403 Forbidden
    unknown_payload = make_payload("edge-rogue-99")
    r3 = requests.post(
        endpoint,
        json=unknown_payload,
        headers={"X-Edge-Signature": sign_payload(rogue_key, unknown_payload)},
        timeout=15,
    )
    assert r3.status_code == 403, f"Expected 403, got {r3.status_code}: {r3.text}"
    print(f"  [PASS] Proof 3: Unregistered rogue device rejected ({r3.status_code}: {r3.json()['error']})")

    # Proof 4: Captured / Revoked edge device holding real private key -> 403 Kill-Switch
    revoked_payload = make_payload("edge-captured-02")
    r4 = requests.post(
        endpoint,
        json=revoked_payload,
        headers={"X-Edge-Signature": sign_payload(revoked_key, revoked_payload)},
        timeout=15,
    )
    assert r4.status_code == 403, f"Expected 403, got {r4.status_code}: {r4.text}"
    print(f"  [PASS] Proof 4: Revoked/captured device kill-switch enforced ({r4.status_code}: {r4.json()['error']})")

    # Proof 5: Tampered GPS payload after signing -> 401 Invalid Ed25519 Signature
    tampered_payload = make_payload("edge-alpha-01")
    good_sig = sign_payload(active_key, tampered_payload)
    tampered_payload["telemetry"]["lat"] = 38.9073  # Altered by 0.0001 degree after signing
    r5 = requests.post(endpoint, json=tampered_payload, headers={"X-Edge-Signature": good_sig}, timeout=15)
    assert r5.status_code == 401, f"Expected 401, got {r5.status_code}: {r5.text}"
    print(f"  [PASS] Proof 5: Tampered GPS payload rejected ({r5.status_code}: {r5.json()['error']})")

    # Proof 6: Replay Attack (sent_at expired by 300 seconds) -> 401 Anti-Replay
    stale_payload = make_payload("edge-alpha-01", sent_at=time.time() - 300)
    r6 = requests.post(
        endpoint,
        json=stale_payload,
        headers={"X-Edge-Signature": sign_payload(active_key, stale_payload)},
        timeout=15,
    )
    assert r6.status_code == 401, f"Expected 401, got {r6.status_code}: {r6.text}"
    print(f"  [PASS] Proof 6: Stale replay attack (300s old sent_at) rejected ({r6.status_code}: {r6.json()['error']})")

    print("\n=== ALL 6 PHASE 2 ZERO TRUST & IDEMPOTENCY PROOFS PASSED ===")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\n[FAIL] {exc}")
        sys.exit(1)
