"""Starter stub for Phase 1 infrastructure verification (upgraded in Phase 2)."""
import json
import os


def lambda_handler(event, context):
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({
            "status": "phase1-cloud-foundation-online",
            "queue_configured": bool(os.environ.get("SQS_QUEUE_URL")),
            "registry_configured": bool(os.environ.get("DEVICE_REGISTRY_TABLE")),
        }),
    }
