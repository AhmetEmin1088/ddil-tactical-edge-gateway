"""
Offline Automated Security & Resilience Unit Test Suite (Phase 4 CI).

Tests the real production handlers (cloud/ingest/handler.py, cloud/processor/handler.py)
and edge storage engine (edge/edge_node.py) with mocked AWS SDK backends so CI stays
fast, repeatable, and green with zero live AWS credentials.
"""

import base64
import importlib.util
import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Set safe dummy environment variables before importing production Lambda handlers
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("DEVICE_REGISTRY_TABLE", "unit-test-device-registry")
os.environ.setdefault("SQS_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/123456789012/unit-test-queue")
os.environ.setdefault("TELEMETRY_STORE_TABLE", "unit-test-telemetry-store")

ROOT = Path(__file__).resolve().parent.parent


def load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ingest_mod = load_module("ingest_handler", "cloud/ingest/handler.py")
processor_mod = load_module("processor_handler", "cloud/processor/handler.py")
edge_mod = load_module("edge_node", "edge/edge_node.py")


class FakeRegistryTable:
    def __init__(self, items: dict[str, dict]):
        self.items = items

    def get_item(self, Key: dict):
        item = self.items.get(Key["device_id"])
        return {"Item": item} if item else {}


class FakeSQSClient:
    def __init__(self):
        self.sent_messages: list[dict] = []

    def send_message(self, QueueUrl: str, MessageBody: str):
        self.sent_messages.append({"QueueUrl": QueueUrl, "MessageBody": MessageBody})
        return {"MessageId": f"mock-sqs-{len(self.sent_messages)}"}


class FakeTelemetryStoreTable:
    """Simulates DynamoDB atomic Conditional Write (attribute_not_exists(event_id))."""

    def __init__(self):
        self.items: dict[str, dict] = {}

    def put_item(self, Item: dict, ConditionExpression: str | None = None):
        eid = Item["event_id"]
        if ConditionExpression == "attribute_not_exists(event_id)" and eid in self.items:
            raise ClientError(
                {"Error": {"Code": "ConditionalCheckFailedException", "Message": "Duplicate event_id"}},
                "PutItem",
            )
        self.items[eid] = Item


def pub_b64(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def sign_payload(private_key: Ed25519PrivateKey, payload: dict) -> str:
    sig = private_key.sign(ingest_mod.canonical_bytes(payload))
    return base64.b64encode(sig).decode("ascii")


def make_payload(device_id: str, event_id: str = "evt-unit-01", sent_at: float | None = None) -> dict:
    return {
        "event_id": event_id,
        "device_id": device_id,
        "sequence_num": 1,
        "captured_at": (datetime.now(timezone.utc) - timedelta(minutes=45)).isoformat(),
        "sent_at": round(time.time() if sent_at is None else sent_at, 3),
        "telemetry": {"lat": 38.9072, "lon": -77.0369, "battery_pct": 88},
    }


def api_event(payload: dict, signature: str) -> dict:
    return {
        "headers": {"X-Edge-Signature": signature, "Content-Type": "application/json"},
        "body": json.dumps(payload),
        "isBase64Encoded": False,
    }


class TestDDILSecurityAndResilience(unittest.TestCase):
    def setUp(self):
        self.active_key = Ed25519PrivateKey.generate()
        self.revoked_key = Ed25519PrivateKey.generate()
        self.rogue_key = Ed25519PrivateKey.generate()

        self.fake_registry = FakeRegistryTable(
            {
                "edge-alpha-01": {"device_id": "edge-alpha-01", "public_key_b64": pub_b64(self.active_key), "status": "ACTIVE"},
                "edge-captured-02": {"device_id": "edge-captured-02", "public_key_b64": pub_b64(self.revoked_key), "status": "REVOKED"},
            }
        )
        self.fake_sqs = FakeSQSClient()
        self.fake_store = FakeTelemetryStoreTable()

        ingest_mod.REGISTRY_TABLE = self.fake_registry
        ingest_mod.sqs = self.fake_sqs
        processor_mod.TELEMETRY_TABLE = self.fake_store

    def test_1_valid_delayed_blackout_packet_accepted_202(self):
        payload = make_payload("edge-alpha-01", event_id="evt-blackout-01")
        sig = sign_payload(self.active_key, payload)
        resp = ingest_mod.lambda_handler(api_event(payload, sig), None)

        self.assertEqual(resp["statusCode"], 202)
        self.assertEqual(len(self.fake_sqs.sent_messages), 1)
        enqueued = json.loads(self.fake_sqs.sent_messages[0]["MessageBody"])
        self.assertTrue(enqueued["verified_ed25519"])
        self.assertEqual(enqueued["event_id"], "evt-blackout-01")

    def test_2_unknown_rogue_device_rejected_403(self):
        payload = make_payload("edge-rogue-99")
        sig = sign_payload(self.rogue_key, payload)
        resp = ingest_mod.lambda_handler(api_event(payload, sig), None)

        self.assertEqual(resp["statusCode"], 403)
        self.assertEqual(len(self.fake_sqs.sent_messages), 0)

    def test_3_revoked_device_kill_switch_rejected_403(self):
        payload = make_payload("edge-captured-02")
        sig = sign_payload(self.revoked_key, payload)
        resp = ingest_mod.lambda_handler(api_event(payload, sig), None)

        self.assertEqual(resp["statusCode"], 403)
        self.assertIn("REVOKED", json.loads(resp["body"])["error"])
        self.assertEqual(len(self.fake_sqs.sent_messages), 0)

    def test_4_tampered_gps_payload_rejected_401(self):
        payload = make_payload("edge-alpha-01")
        sig = sign_payload(self.active_key, payload)
        payload["telemetry"]["lat"] = 38.9073  # Altered after signing
        resp = ingest_mod.lambda_handler(api_event(payload, sig), None)

        self.assertEqual(resp["statusCode"], 401)
        self.assertEqual(len(self.fake_sqs.sent_messages), 0)

    def test_5_stale_replay_attack_rejected_401(self):
        payload = make_payload("edge-alpha-01", sent_at=time.time() - 300)
        sig = sign_payload(self.active_key, payload)
        resp = ingest_mod.lambda_handler(api_event(payload, sig), None)

        self.assertEqual(resp["statusCode"], 401)
        self.assertIn("Replay protection", json.loads(resp["body"])["error"])
        self.assertEqual(len(self.fake_sqs.sent_messages), 0)

    def test_6_processor_idempotent_duplicate_skip(self):
        body = json.dumps({"event_id": "evt-dup-01", "device_id": "edge-alpha-01", "sequence_num": 1, "telemetry": {"lat": 38.9}})
        sqs_event = {"Records": [{"messageId": "m-1", "body": body}, {"messageId": "m-2", "body": body}]}

        result = processor_mod.lambda_handler(sqs_event, None)
        self.assertEqual(result, {"batchItemFailures": []})
        self.assertEqual(len(self.fake_store.items), 1)

    def test_7_processor_partial_batch_failure_isolates_poison_message(self):
        good_body = json.dumps({"event_id": "evt-good-01", "device_id": "edge-alpha-01", "sequence_num": 2, "telemetry": {"lat": 38.9}})
        sqs_event = {
            "Records": [
                {"messageId": "m-good", "body": good_body},
                {"messageId": "m-poison", "body": "{not-valid-json"},
            ]
        }

        result = processor_mod.lambda_handler(sqs_event, None)
        self.assertEqual(result, {"batchItemFailures": [{"itemIdentifier": "m-poison"}]})
        self.assertIn("evt-good-01", self.fake_store.items)

    def test_8_edge_sqlite_wal_store_and_forward_persistence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "edge_queue.db"
            conn = edge_mod.init_db(db_path)
            try:
                mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                self.assertEqual(mode.lower(), "wal")

                conn.execute(
                    """
                    INSERT INTO telemetry_queue (event_id, sequence_num, captured_at, telemetry_json, telemetry_sha256)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    ("evt-wal-01", 1, "2026-12-14T00:00:00+00:00", '{"lat":38.9}', "abc123"),
                )
                conn.commit()

                pending = conn.execute("SELECT COUNT(*) FROM telemetry_queue WHERE status = 'PENDING'").fetchone()[0]
                self.assertEqual(pending, 1)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
