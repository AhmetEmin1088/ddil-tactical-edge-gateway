output "telemetry_endpoint" {
  description = "HTTPS endpoint for tactical edge nodes to submit signed telemetry"
  value       = "${aws_apigatewayv2_api.edge_api.api_endpoint}/v1/telemetry"
}

output "device_registry_table" {
  description = "DynamoDB table storing registered Edge Node public keys and status"
  value       = aws_dynamodb_table.device_registry.name
}

output "telemetry_store_table" {
  description = "DynamoDB table storing verified, deduplicated tactical telemetry"
  value       = aws_dynamodb_table.telemetry_store.name
}

output "sqs_queue_url" {
  description = "Main SQS telemetry buffer queue URL"
  value       = aws_sqs_queue.telemetry_queue.url
}

output "sqs_dlq_url" {
  description = "Dead-Letter Queue URL for isolated failed messages"
  value       = aws_sqs_queue.telemetry_dlq.url
}
