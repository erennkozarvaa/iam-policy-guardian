output "lambda_name" {
  value = aws_lambda_function.analyzer.function_name
}

output "findings_table" {
  value = aws_dynamodb_table.findings.name
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}
