output "instance_id" {
  value = aws_instance.host.id
}

output "public_ipv4" {
  value = aws_instance.host.public_ip
}

output "cloudwatch_log_group" {
  value = aws_cloudwatch_log_group.services.name
}

output "reports_bucket" {
  value = try(aws_s3_bucket.reports[0].bucket, null)
}
