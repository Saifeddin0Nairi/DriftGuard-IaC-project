resource "aws_iam_role" "reader" {
  name        = "driftguard-report-reader"
  description = "Lets a virtual machine read the reports, and nothing else"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Least privilege: one action, one folder of one bucket.
resource "aws_iam_role_policy" "read_reports" {
  name = "read-reports"
  role = aws_iam_role.reader.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ReadReports"
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["${aws_s3_bucket.reports.arn}/reports/*"]
    }]
  })
}

# "Exclusive" means: any other policy on this role is drift. Without these two resources,
# Terraform would not notice AdministratorAccess attached by hand.
resource "aws_iam_role_policies_exclusive" "reader" {
  role_name    = aws_iam_role.reader.name
  policy_names = [aws_iam_role_policy.read_reports.name]
}

resource "aws_iam_role_policy_attachments_exclusive" "reader" {
  role_name   = aws_iam_role.reader.name
  policy_arns = []
}
