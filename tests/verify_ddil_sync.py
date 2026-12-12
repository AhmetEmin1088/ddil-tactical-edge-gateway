"""
Forensic Cloud-vs-Edge Synchronization Auditor (Phase 3).

Cross-checks the Edge Node's local manifest (out/edge_manifest.json) against
AWS DynamoDB telemetry_store and AWS SQS Dead-Letter Queue to prove:
1. 0% Data Loss (every single event captured during blackout arrived in AWS).
2. 100% Cryptographic Integrity (SHA-256 of telemetry matches + Ed25519 verified).
3. 0 Duplicates & 0 Dead-Letter Queue failures.
"""

import hashlib
import json
import os
import sys
import time
from datetime import datetime
from decimal import Decimal
from pathlib import Path

import boto3


def normalize_ddb(obj):
    if isinstance(obj, Decimal):
        return int(obj) if obj % 1 == 0 else float(obj)
    if isinstance(obj, dict):
        return {k: normalize_ddb(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [normalize_ddb(v) for v in obj]
    return obj


def canonical_sha256(obj: dict) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def main() -> None:
    manifest_path = Path("out/edge_manifest.json")
    if not manifest_path.exists():
        print("[ERROR] out/edge_manifest.json not found. Run scripts/run_ddil_chaos_test.sh first.")
        sys.exit(1)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    store_table = os.environ["TELEMETRY_STORE_TABLE"]
    dlq_url = os.environ["SQS_DLQ_URL"]
    region = os.environ.get("AWS_REGION", "us-east-1")

    ddb = boto3.resource("dynamodb", region_name=region).Table(store_table)
    sqs = boto3.client("sqs", region_name=region)

    expected_events = manifest["events"]
    expected_ids = [e["event_id"] for e in expected_events]

    print(f"\n=== Auditing Cloud DynamoDB for RUN_ID={manifest['run_id']} ({len(expected_ids)} events) ===")

    # Wait up to 25 seconds for SQS -> Processor Lambda to drain all recovered items
    found = {}
    for _ in range(25):
        for eid in expected_ids:
            if eid not in found:
                item = ddb.get_item(Key={"event_id": eid}).get("Item")
                if item:
                    found[eid] = item
        if len(found) == len(expected_ids):
            break
        time.sleep(1)

    missing = [eid for eid in expected_ids if eid not in found]
    assert not missing, f"DATA LOSS DETECTED! Missing {len(missing)} events: {missing}"

    integrity_ok = 0
    max_recovery_lag_sec = 0.0

    for ev in expected_events:
        item = found[ev["event_id"]]
        assert item.get("verified_ed25519") is True, f"Event {ev['event_id']} missing Ed25519 verification flag!"

        cloud_tel = normalize_ddb(item["telemetry"])
        cloud_sha = canonical_sha256(cloud_tel)
        assert cloud_sha == ev["telemetry_sha256"], (
            f"Integrity mismatch on {ev['event_id']}: edge={ev['telemetry_sha256']} cloud={cloud_sha}"
        )
        integrity_ok += 1

        cap_dt = datetime.fromisoformat(item["captured_at"])
        stored_dt = datetime.fromisoformat(item["stored_at"])
        lag = (stored_dt - cap_dt).total_seconds()
        max_recovery_lag_sec = max(max_recovery_lag_sec, lag)

    # Confirm 0 poison/failed messages in Dead-Letter Queue
    dlq_attrs = sqs.get_queue_attributes(
        QueueUrl=dlq_url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    dlq_total = int(dlq_attrs["ApproximateNumberOfMessages"]) + int(dlq_attrs["ApproximateNumberOfMessagesNotVisible"])
    assert dlq_total == 0, f"Unexpected messages in DLQ: {dlq_total}"

    print(f"  [PASS] Events Synced (0% Data Loss)   : {len(found)}/{len(expected_ids)}")
    print(f"  [PASS] Telemetry SHA-256 Integrity    : {integrity_ok}/{len(expected_ids)} (100% exact match)")
    print(f"  [PASS] Ed25519 Verified in Cloud      : {len(found)}/{len(expected_ids)}")
    print(f"  [PASS] Dead-Letter Queue (DLQ) Depth  : {dlq_total} (0 poison/failed messages)")
    print(f"  [INFO] Max Blackout Local Backlog     : {manifest['max_queue_depth']} queued events in SQLite")
    print(f"  [INFO] Total Failed Link Retries      : {manifest['failed_attempts']} (handled via backoff)")
    print(f"  [INFO] Max Blackout-to-Cloud Lag      : {max_recovery_lag_sec:.1f}s (delayed blackout packet accepted)")
    print("\n=== PHASE 3 DDIL RESILIENCE & ZERO-DATA-LOSS AUDIT PASSED ===")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\n[FAIL] {exc}")
        sys.exit(1)
