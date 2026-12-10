"""
Idempotent Telemetry Processor (AWS Lambda).

Consumes verified telemetry envelopes from AWS SQS and writes them to DynamoDB
using atomic Conditional Writes (attribute_not_exists(event_id)):
- Guarantees 0 duplicate rows even if DDIL network retries deliver a packet twice.
- Uses Partial Batch Failure reporting so broken messages route cleanly to the DLQ.
"""

import json
import os
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError

dynamodb = boto3.resource("dynamodb")
TELEMETRY_TABLE = dynamodb.Table(os.environ["TELEMETRY_STORE_TABLE"])


def lambda_handler(event, context):
    batch_item_failures = []

    for record in event.get("Records", []):
        msg_id = record["messageId"]
        try:
            item = json.loads(record["body"], parse_float=Decimal)
            item["stored_at"] = datetime.now(timezone.utc).isoformat()

            TELEMETRY_TABLE.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(event_id)",
            )
            print(f"[STORED] event_id={item['event_id']} device_id={item['device_id']} seq={item['sequence_num']}")

        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                # Idempotent duplicate: already stored safely, let SQS delete the duplicate
                print(f"[IDEMPOTENT-SKIP] Duplicate event_id already stored (sqs_msg_id={msg_id})")
            else:
                print(f"[ERROR] DynamoDB failure on sqs_msg_id={msg_id}: {exc}")
                batch_item_failures.append({"itemIdentifier": msg_id})
        except Exception as exc:
            print(f"[ERROR] Malformed message sqs_msg_id={msg_id} (will route to DLQ): {exc}")
            batch_item_failures.append({"itemIdentifier": msg_id})

    return {"batchItemFailures": batch_item_failures}
