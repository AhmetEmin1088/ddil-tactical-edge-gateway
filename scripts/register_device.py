"""
Provision a tactical Edge Node with an Ed25519 key pair.
- Saves the PRIVATE key strictly locally under keys/<device_id>.pem (chmod 600, gitignored).
- Registers ONLY the PUBLIC key + status (ACTIVE/REVOKED) in AWS DynamoDB device_registry.
"""

import argparse
import base64
import os
from datetime import datetime, timezone
from pathlib import Path

import boto3
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main() -> None:
    parser = argparse.ArgumentParser(description="Register a tactical edge node in AWS DynamoDB")
    parser.add_argument("--device-id", required=True, help="Unique edge node ID (e.g. edge-alpha-01)")
    parser.add_argument("--table", required=True, help="DynamoDB device_registry table name")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--status", default="ACTIVE", choices=["ACTIVE", "REVOKED"])
    args = parser.parse_args()

    keys_dir = Path("keys")
    keys_dir.mkdir(exist_ok=True)
    key_path = keys_dir / f"{args.device_id}.pem"

    private_key = Ed25519PrivateKey.generate()
    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_path.write_bytes(pem_bytes)
    os.chmod(key_path, 0o600)

    pub_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")

    table = boto3.resource("dynamodb", region_name=args.region).Table(args.table)
    table.put_item(
        Item={
            "device_id": args.device_id,
            "public_key_b64": pub_b64,
            "status": args.status,
            "registered_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    print(f"[REGISTERED] device_id={args.device_id} status={args.status} key_saved={key_path} (private key NEVER leaves local)")


if __name__ == "__main__":
    main()
