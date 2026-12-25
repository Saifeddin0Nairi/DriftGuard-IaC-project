output "vpc_id" {
  value = aws_vpc.lab.id
}

output "admin_security_group_id" {
  value = aws_security_group.admin.id
}

output "bucket" {
  value = aws_s3_bucket.reports.bucket
}

output "role" {
  value = aws_iam_role.reader.name
}
