resource "random_id" "suffix" {
  byte_length = 3
}

locals {
  name_prefix = "${var.project_name}-${random_id.suffix.hex}"
}

# 1. Zero Trust Device Registry (holds Edge Node public keys + ACTIVE/REVOKED status)
resource "aws_dynamodb_table" "device_registry" {
  name         = "${local.name_prefix}-device-registry"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "device_id"

  attribute {
    name = "device_id"
    type = "S"
  }

  server_side_encryption {
    enabled = true
  }
}

# 2. Telemetry Store (final durable storage with event_id as unique key for idempotency)
resource "aws_dynamodb_table" "telemetry_store" {
  name         = "${local.name_prefix}-telemetry-store"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "event_id"

  attribute {
    name = "event_id"
    type = "S"
  }

  server_side_encryption {
    enabled = true
  }
}

# 3. Dead-Letter Queue (isolates failed/poison messages so zero data is silently lost)
resource "aws_sqs_queue" "telemetry_dlq" {
  name                      = "${local.name_prefix}-telemetry-dlq"
  message_retention_seconds = 1209600 # 14 days
  sqs_managed_sse_enabled   = true
}

# 4. Main Buffer Queue (absorbs post-blackout traffic bursts)
resource "aws_sqs_queue" "telemetry_queue" {
  name                       = "${local.name_prefix}-telemetry-queue"
  visibility_timeout_seconds = 60
  message_retention_seconds  = 345600 # 4 days
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.telemetry_dlq.arn
    maxReceiveCount     = 2
  })
}
