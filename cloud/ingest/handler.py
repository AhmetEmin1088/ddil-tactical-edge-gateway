"""
Zero Trust Edge Ingest Gatekeeper (AWS Lambda).

Validates every incoming tactical edge packet before it enters AWS SQS:
1. Enforces required schema fields.
2. Enforces fresh transmission timestamp (sent_at) within +/- MAX_CLOCK_SKEW_SEC (Anti-Replay).
3. Verifies device exists in DynamoDB device_registry with status == ACTIVE (Kill-Switch).
4. Verifies Ed25519 cryptographic signature over canonical JSON payload (Integrity & Identity).
5. Pushes verified telemetry envelope to AWS SQS and responds 202 Accepted.
"""

import base64
import hashlib
import json
import os
import time
from datetime import datetime, timezone

import boto3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

dynamodb = boto3.resource("dynamodb")
sqs = boto3.client("sqs")

REGISTRY_TABLE = dynamodb.Table(os.environ["DEVICE_REGISTRY_TABLE"])
SQS_QUEUE_URL = os.environ["SQS_QUEUE_URL"]
MAX_CLOCK_SKEW_SEC = int(os.environ.get("MAX_CLOCK_SKEW_SEC", "120"))

REQUIRED_FIELDS = {"event_id", "device_id", "captured_at", "sent_at", "sequence_num", "telemetry"}


def _response(status_code: int, body: dict) -> dict:
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }


def canonical_bytes(payload: dict) -> bytes:
    """Deterministic UTF-8 JSON representation used for signing and verification."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def lambda_handler(event, context):
    # 1. Extract headers (case-insensitive) and decode body
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    sig_b64 = headers.get("x-edge-signature")
    if not sig_b64:
        return _response(401, {"error": "Missing X-Edge-Signature header"})

    raw_body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        raw_body = base64.b64decode(raw_body).decode("utf-8")

    try:
        payload = json.loads(raw_body)
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object")
    except Exception:
        return _response(400, {"error": "Malformed JSON payload"})

    missing = REQUIRED_FIELDS - set(payload.keys())
    if missing:
        return _response(400, {"error": f"Missing required fields: {sorted(missing)}"})

    # 2. Anti-Replay Check: sent_at must be fresh (captured_at may be older due to DDIL blackout)
    try:
        sent_at = float(payload["sent_at"])
    except (TypeError, ValueError):
        return _response(400, {"error": "sent_at must be a numeric Unix epoch timestamp"})

    now = time.time()
    if abs(now - sent_at) > MAX_CLOCK_SKEW_SEC:
        return _response(
            401,
            {
                "error": "Replay protection triggered: sent_at timestamp outside allowed window",
                "skew_seconds": round(abs(now - sent_at), 2),
                "max_allowed_seconds": MAX_CLOCK_SKEW_SEC,
            },
        )

    # 3. Zero Trust Device Lookup & Kill-Switch Check
    device_id = str(payload["device_id"])
    reg = REGISTRY_TABLE.get_item(Key={"device_id": device_id}).get("Item")
    if not reg:
        return _response(403, {"error": "Unknown edge device (not registered)"})

    if reg.get("status") != "ACTIVE":
        return _response(403, {"error": f"Edge device rejected (status={reg.get('status')})"})

    # 4. Ed25519 Cryptographic Signature Verification
    try:
        pub_bytes = base64.b64decode(reg["public_key_b64"])
        sig_bytes = base64.b64decode(sig_b64)
        public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        payload_bytes = canonical_bytes(payload)
        public_key.verify(sig_bytes, payload_bytes)
    except (InvalidSignature, ValueError, KeyError):
        return _response(401, {"error": "Invalid Ed25519 signature or tampered payload"})

    # 5. Enqueue Verified Telemetry to SQS Buffer
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    envelope = {
        "event_id": str(payload["event_id"]),
        "device_id": device_id,
        "sequence_num": int(payload["sequence_num"]),
        "captured_at": str(payload["captured_at"]),
        "sent_at": sent_at,
        "ingested_at": datetime.now(timezone.utc).isoformat(),
        "payload_sha256": payload_sha256,
        "verified_ed25519": True,
        "telemetry": payload["telemetry"],
    }

    sqs_res = sqs.send_message(
        QueueUrl=SQS_QUEUE_URL,
        MessageBody=json.dumps(envelope, sort_keys=True),
    )

    return _response(
        202,
        {
            "status": "accepted",
            "event_id": envelope["event_id"],
            "payload_sha256": payload_sha256,
            "sqs_message_id": sqs_res["MessageId"],
        },
    )
