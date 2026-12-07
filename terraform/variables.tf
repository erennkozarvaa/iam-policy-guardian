variable "project" {
  type    = string
  default = "iam-policy-guardian"
}

variable "alert_email" {
  type        = string
  description = "E-mail address that receives alerts (confirm the SNS subscription e-mail)."
}

variable "model_id" {
  type        = string
  description = "Bedrock model or inference profile ID. Check the Bedrock console for what is enabled in your account."
  default     = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
}

variable "bedrock_region" {
  type    = string
  default = "us-east-1"
}

variable "alert_min_severity" {
  type    = string
  default = "HIGH"
  validation {
    condition     = contains(["LOW", "MEDIUM", "HIGH"], var.alert_min_severity)
    error_message = "Must be LOW, MEDIUM or HIGH."
  }
}
