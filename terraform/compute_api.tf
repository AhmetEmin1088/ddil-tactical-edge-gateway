data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# Package Python Lambdas into ZIP files
data "archive_file" "ingest_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../cloud/ingest"
  output_path = "${path.module}/../build/ingest.zip"
}

data "archive_file" "processor_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../cloud/processor"
  output_path = "${path.module}/../build/processor.zip"
}


# Package Ed25519 cryptography Lambda Layer (built via scripts/build_layer.sh)
data "archive_file" "crypto_layer_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../build/crypto_layer"
  output_path = "${path.module}/../build/crypto_layer.zip"
}

resource "aws_lambda_layer_version" "crypto_layer" {
  layer_name               = "${local.name_prefix}-crypto-layer"
  filename                 = data.archive_file.crypto_layer_zip.output_path
  source_code_hash         = data.archive_file.crypto_layer_zip.output_base64sha256
  compatible_runtimes      = ["python3.12"]
  compatible_architectures = ["x86_64"]
}

# Shared Lambda AssumeRole Trust Policy
data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# --- INGEST LAMBDA (Edge Gatekeeper) ---

resource "aws_cloudwatch_log_group" "ingest_logs" {
  name              = "/aws/lambda/${local.name_prefix}-ingest"
  retention_in_days = 7
}

resource "aws_iam_role" "ingest_role" {
  name               = "${local.name_prefix}-ingest-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json
}

data "aws_iam_policy_document" "ingest_policy" {
  statement {
    sid       = "ReadDeviceRegistryOnly"
    effect    = "Allow"
    actions   = ["dynamodb:GetItem"]
    resources = [aws_dynamodb_table.device_registry.arn]
  }

  statement {
    sid       = "EnqueueVerifiedTelemetryOnly"
    effect    = "Allow"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.telemetry_queue.arn]
  }

  statement {
    sid    = "WriteOwnLogsOnly"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents"
    ]
    resources = ["${aws_cloudwatch_log_group.ingest_logs.arn}:*"]
  }
}

resource "aws_iam_role_policy" "ingest_least_privilege" {
  name   = "ingest-least-privilege"
  role   = aws_iam_role.ingest_role.id
  policy = data.aws_iam_policy_document.ingest_policy.json
}

resource "aws_lambda_function" "ingest" {
  function_name    = "${local.name_prefix}-ingest"
  role             = aws_iam_role.ingest_role.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  architectures    = ["x86_64"]
  filename         = data.archive_file.ingest_zip.output_path
  source_code_hash = data.archive_file.ingest_zip.output_base64sha256
  timeout          = 15
  memory_size      = 256
  layers           = [aws_lambda_layer_version.crypto_layer.arn]

  environment {
    variables = {
      DEVICE_REGISTRY_TABLE = aws_dynamodb_table.device_registry.name
      SQS_QUEUE_URL         = aws_sqs_queue.telemetry_queue.url
      MAX_CLOCK_SKEW_SEC    = "120"
    }
  }

  depends_on = [aws_cloudwatch_log_group.ingest_logs]
}

# --- PROCESSOR LAMBDA (Idempotent Cloud Writer) ---

resource "aws_cloudwatch_log_group" "processor_logs" {
  name              = "/aws/lambda/${local.name_prefix}-processor"
  retention_in_days = 7
}

resource "aws_iam_role" "processor_role" {
  name               = "${local.name_prefix}-processor-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json
}

data "aws_iam_policy_document" "processor_policy" {
  statement {
    sid    = "ConsumeTelemetryQueueOnly"
    effect = "Allow"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:GetQueueAttributes"
    ]
    resources = [aws_sqs_queue.telemetry_queue.arn]
  }

  statement {
    sid       = "WriteTelemetryStoreOnly"
    effect    = "Allow"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.telemetry_store.arn]
  }

  statement {
    sid    = "WriteOwnLogsOnly"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents"
    ]
    resources = ["${aws_cloudwatch_log_group.processor_logs.arn}:*"]
  }
}

resource "aws_iam_role_policy" "processor_least_privilege" {
  name   = "processor-least-privilege"
  role   = aws_iam_role.processor_role.id
  policy = data.aws_iam_policy_document.processor_policy.json
}

resource "aws_lambda_function" "processor" {
  function_name    = "${local.name_prefix}-processor"
  role             = aws_iam_role.processor_role.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  architectures    = ["x86_64"]
  filename         = data.archive_file.processor_zip.output_path
  source_code_hash = data.archive_file.processor_zip.output_base64sha256
  timeout          = 15
  memory_size      = 256

  environment {
    variables = {
      TELEMETRY_STORE_TABLE = aws_dynamodb_table.telemetry_store.name
    }
  }

  depends_on = [aws_cloudwatch_log_group.processor_logs]
}

# Connect SQS -> Processor Lambda with Partial Batch Failure isolation
resource "aws_lambda_event_source_mapping" "sqs_to_processor" {
  event_source_arn        = aws_sqs_queue.telemetry_queue.arn
  function_name           = aws_lambda_function.processor.arn
  batch_size              = 10
  function_response_types = ["ReportBatchItemFailures"]
}

# --- API GATEWAY (HTTPS Front Door with Rate Limiting) ---

resource "aws_apigatewayv2_api" "edge_api" {
  name          = "${local.name_prefix}-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "ingest_integration" {
  api_id                 = aws_apigatewayv2_api.edge_api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.ingest.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "telemetry_route" {
  api_id    = aws_apigatewayv2_api.edge_api.id
  route_key = "POST /v1/telemetry"
  target    = "integrations/${aws_apigatewayv2_integration.ingest_integration.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.edge_api.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_burst_limit = 40
    throttling_rate_limit  = 20
  }
}

resource "aws_lambda_permission" "allow_api_gateway" {
  statement_id  = "AllowExecutionFromAPIGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.ingest.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.edge_api.execution_arn}/*/*"
}
