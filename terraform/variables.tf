variable "aws_region" {
  description = "AWS region for the DDIL Cloud Ingest Pipeline"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Base name prefix for all cloud resources"
  type        = string
  default     = "ddil-edge-gateway"
}
