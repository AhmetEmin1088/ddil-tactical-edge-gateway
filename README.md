# DDIL Tactical Edge-to-Cloud Store-and-Forward Gateway

**Zero Data Loss Under Blackout. Passwordless Ed25519 Edge Identity. Idempotent Serverless AWS Ingest. Supply-Chain Hardened CI/CD.**

## Project Overview
This project implements a resilient, Zero Trust telemetry pipeline connecting a Dockerized **Edge Node** to a serverless **AWS** backend designed for **DDIL** environments (**Denied, Disrupted, Intermittent, and Limited** networks).

When connectivity drops completely during a blackout, the Edge Node continues buffering telemetry locally in a durable **SQLite (WAL)** store-and-forward queue. Once the link recovers, it signs each packet with its local **Ed25519** private key and drains the backlog using exponential backoff with jitter. On the cloud side, **AWS API Gateway**, **AWS Lambda**, **AWS SQS (+ DLQ)**, and **AWS DynamoDB** enforce cryptographic device identity, instant device revocation, anti-replay checks, and duplicate-free storage.

---

## Key Engineering Decisions
* **Zero Shared Secrets (Ed25519 Asymmetric Identity):** Each Edge Node holds a local private key (`chmod 600`, mounted read-only `:ro` in Docker, never uploaded to AWS or GitHub). AWS DynamoDB (`device_registry`) stores only public keys and `ACTIVE` / `REVOKED` status flags, enabling an instant kill-switch if a field device is captured.
* **Solving the DDIL Replay Paradox (`captured_at` vs. `sent_at`):** Standard replay protection drops packets older than a few minutes, which would discard legitimate data queued during a blackout. Here, every signed packet separates `captured_at` (original sensor timestamp during blackout) from `sent_at` (fresh Unix epoch stamped right before transmission). AWS enforces `±120s` freshness on `sent_at` only—accepting delayed blackout data while blocking intercepted packet replays.
* **Decoupled Burst Absorption & Isolation:** Verified packets enter **AWS SQS** before DynamoDB writes so post-blackout traffic spikes do not overwhelm storage. Processor Lambda uses **Partial Batch Failure** (`ReportBatchItemFailures`) and a **Dead-Letter Queue (DLQ)** (`maxReceiveCount = 2`) so failed messages are isolated rather than silently dropped.
* **Exactly-Once Storage (Idempotency):** On flickering links, retries can deliver the same packet twice. Processor Lambda writes to DynamoDB using an atomic conditional expression (`attribute_not_exists(event_id)`), keeping exactly one row per event.
* **Least-Privilege Micro-Services & Container:** Ingest Lambda can only read `device_registry` and write to SQS; Processor Lambda can only read SQS and write to `telemetry_store`. The Edge application runs inside Docker as an unprivileged non-root user (`USER edgeuser`) with `--cap-add=NET_ADMIN` (never `--privileged`), so the app itself cannot alter kernel networking while the external chaos harness injects `tc netem` faults via `docker exec -u 0`.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Edge["Tactical Edge Node (Docker Container)"]
        S["Sensor Thread<br/>(Every 2s)"] --> Q[("SQLite WAL<br/>Store-and-Forward Queue")]
        Q --> W["Sync Worker<br/>(Ed25519 Sign + Backoff)"]
    end

    W -->|"HTTPS POST /v1/telemetry<br/>(Linux tc netem DDIL Faults)"| API["AWS API Gateway<br/>(HTTP API + Throttling)"]

    subgraph AWS["Serverless AWS Cloud Pipeline (Terraform)"]
        API --> ING["Ingest Lambda<br/>(Verify Ed25519, Kill-Switch, ±120s sent_at)"]
        ING -.->|"GetItem (Public Key & Status)"| REG[("DynamoDB<br/>device_registry")]
        ING -->|"202 Accepted / Enqueue"| SQS["AWS SQS Queue<br/>(Burst Buffer)"]
        SQS -->|"After 2 Failures"| DLQ["AWS SQS DLQ<br/>(14-Day Quarantine)"]
        SQS -->|"Batch + Partial Failure"| PROC["Processor Lambda<br/>(Idempotent Writer)"]
        PROC -->|"PutItem (attribute_not_exists)"| STORE[("DynamoDB<br/>telemetry_store")]
    end
```

---

## Live-Verified Security Proofs (Phase 2)
Tested end-to-end against the deployed AWS pipeline via `tests/test_zero_trust_security.py`:

| # | Test Scenario | Enforcement Layer | Live Result |
| :--- | :--- | :--- | :--- |
| **1** | Valid Ed25519-signed packet captured 15 min earlier during blackout | Ingest Lambda + SQS + Processor Lambda | `202 Accepted` & persisted in DynamoDB (`verified_ed25519: true`) |
| **2** | Exact duplicate packet retry (same `event_id`) | DynamoDB Conditional Write (`attribute_not_exists`) | `202 Accepted` at edge; deduplicated cleanly (exactly **1** row stored) |
| **3** | Unregistered rogue device (`edge-rogue-99`) | DynamoDB `device_registry` lookup | `403 Forbidden` (`Unknown edge device (not registered)`) |
| **4** | Captured/revoked device (`edge-captured-02`) holding a real private key | Device Kill-Switch (`status = REVOKED`) | `403 Forbidden` (`Edge device rejected (status=REVOKED)`) |
| **5** | Tampered GPS latitude (`38.9072` → `38.9073` after signing) | Ed25519 signature verification over canonical JSON | `401 Unauthorized` (`Invalid Ed25519 signature or tampered payload`) |
| **6** | Replay attack (`sent_at` expired by 300s) | Anti-replay clock skew check (`±120s`) | `401 Unauthorized` (`Replay protection triggered`) |

---

## Live DDIL Chaos Test & Zero-Data-Loss Audit (Phase 3)
Executed via `scripts/run_ddil_chaos_test.sh` (Linux kernel `tc netem` inside Docker) and audited against AWS DynamoDB and SQS DLQ via `tests/verify_ddil_sync.py`:

### Injected 4-Stage Network Fault Timeline
1. **Stage 1 — Normal Link (0–8s):** Healthy connectivity (`0%` loss); events sync immediately.
2. **Stage 2 — Denied / Total Blackout (8–26s):** `tc netem loss 100%` for 18 seconds; SQLite buffers telemetry while Sync Worker backs off (`1s → 2s → 4s + jitter`).
3. **Stage 3 — Disrupted / Limited (26–40s):** `tc netem delay 350ms 100ms loss 30%` for 14 seconds; degraded link retries and begins draining.
4. **Stage 4 — Link Recovered (40s+):** `tc netem` cleared; remaining backlog drains in order to `0` pending.

### Verified Audit Metrics (`RUN_ID=ddil-20261212120511`)
| Audit Metric | Verified Result |
| :--- | :--- |
| **Events Synced (Data Loss Rate)** | **20 / 20 (0% Data Loss)** |
| **End-to-End SHA-256 Telemetry Integrity** | **20 / 20 (100% exact edge-to-cloud match)** |
| **Cloud Ed25519 Verification Flag** | **20 / 20** |
| **Dead-Letter Queue (DLQ) Depth** | **0** (zero failed/poison messages) |
| **Max Local Blackout Backlog (SQLite)** | **15** queued events |
| **Failed Link Retries Handled via Backoff** | **2** |
| **Max Blackout-to-Cloud Sync Lag** | **31.1s** (accepted without replay false positive) |

---

## Supply-Chain Hardened DevSecOps CI/CD (Phase 4)
Every push and pull request runs a 3-job, zero-credential workflow (`.github/workflows/ddil-devsecops-ci.yml`):
* **Full Commit SHA Pinning & Minimal Tokens:** Every GitHub Action is pinned to an immutable 40-character commit SHA. Workflow defaults to `permissions: {}` with job-level `contents: read` only (**0 AWS keys** and **0 GitHub Secrets** stored).
* **Job 1 — Terraform Validate & Trivy IaC Scan:** Runs `terraform fmt -check`, offline `terraform validate`, and **Trivy** (`severity: HIGH,CRITICAL`, `exit-code: 1`) against `./terraform`.
* **Job 2 — Automated Security & Resilience Unit Tests:** Runs 8 automated tests (`tests/test_unit_security.py`) verifying Ed25519 signatures, rogue/revoked device rejection, GPS tampering, replay blocking, DynamoDB duplicate suppression, partial batch poison-message DLQ routing, and SQLite WAL persistence.
* **Job 3 — Edge Container Build Verification:** Builds `edge/Dockerfile` on every commit to ensure the tactical Edge image stays reproducible.

---

## Repository Structure
```text
ddil-tactical-edge-gateway/
├── .github/workflows/
│   └── ddil-devsecops-ci.yml       # SHA-pinned 3-job DevSecOps CI (Trivy, 8 unit tests, Docker build)
├── README.md
├── requirements.txt                # Local Python test dependencies (boto3, cryptography, requests)
├── cloud/
│   ├── ingest/
│   │   └── handler.py              # Zero Trust gatekeeper Lambda (Ed25519, kill-switch, anti-replay)
│   └── processor/
│       └── handler.py              # Idempotent SQS-to-DynamoDB Lambda (conditional writes + partial batch)
├── edge/
│   ├── Dockerfile                  # Python 3.12-slim + iproute2 (tc netem)
│   └── edge_node.py                # Dual-thread sensor + SQLite WAL store-and-forward sync worker
├── scripts/
│   ├── build_layer.sh              # Builds x86_64 Python 3.12 cryptography Lambda Layer into build/
│   ├── register_device.py          # Generates local Ed25519 key pair (keys/) & registers public key in AWS
│   └── run_ddil_chaos_test.sh      # Runs hardened Edge container & injects 4-stage tc netem faults
├── terraform/
│   ├── providers.tf                # AWS, Random, and Archive providers with default security tags
│   ├── variables.tf                # Region and project naming variables
│   ├── storage_queue.tf            # Encrypted DynamoDB tables (registry + store) & SQS + DLQ
│   ├── compute_api.tf              # Lambdas, crypto layer, separate least-privilege IAM roles, HTTP API
│   └── outputs.tf                  # Exports endpoint URL, DynamoDB table names, and SQS URLs
└── tests/
    ├── test_unit_security.py       # 8 offline automated CI security & resilience unit tests
    ├── test_zero_trust_security.py # 6 live security & idempotency proofs against AWS
    └── verify_ddil_sync.py         # Forensic DynamoDB + DLQ auditor comparing edge manifest to cloud
```

---

## How to Deploy, Test & Clean Up

### 1. Build Crypto Layer & Deploy Cloud Infrastructure
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
./scripts/build_layer.sh

cd terraform
terraform init
terraform apply
```

### 2. Register Devices & Run Phase 2 Security Proofs
```bash
cd ..
export AWS_REGION="us-east-1"
export TELEMETRY_ENDPOINT=$(cd terraform && terraform output -raw telemetry_endpoint)
export DEVICE_REGISTRY_TABLE=$(cd terraform && terraform output -raw device_registry_table)
export TELEMETRY_STORE_TABLE=$(cd terraform && terraform output -raw telemetry_store_table)
export SQS_DLQ_URL=$(cd terraform && terraform output -raw sqs_dlq_url)

python3 scripts/register_device.py --device-id edge-alpha-01 --table "$DEVICE_REGISTRY_TABLE" --status ACTIVE
python3 scripts/register_device.py --device-id edge-captured-02 --table "$DEVICE_REGISTRY_TABLE" --status REVOKED
python3 tests/test_zero_trust_security.py
```

### 3. Run Phase 3 Live DDIL Blackout Test & Cloud Audit
```bash
docker build -t ddil-edge-node:latest ./edge
./scripts/run_ddil_chaos_test.sh
python3 tests/verify_ddil_sync.py
```

### 4. Tear Down AWS Resources
```bash
cd terraform
terraform destroy
```

---

## Tech Stack
**Cloud & Serverless:** AWS API Gateway (HTTP API), AWS Lambda (Python 3.12), AWS SQS (+ DLQ), AWS DynamoDB, AWS IAM, AWS CloudWatch  
**Edge & Network Resilience:** Docker, Linux `tc netem` (`iproute2`), SQLite (WAL Mode), Exponential Backoff with Jitter  
**DevSecOps & Cryptography:** Terraform, GitHub Actions (SHA-Pinned), Trivy IaC Scanner, Ed25519 Digital Signatures (`cryptography`), SHA-256 Integrity Auditing, Python 3.12 (Boto3)
