resource "aws_vpc" "lab" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "driftguard-lab" }
}

# The rules are written inside the security group on purpose. With separate rule
# resources, Terraform would not see, or remove, a rule that somebody adds by hand.
resource "aws_security_group" "web" {
  name        = "driftguard-web"
  description = "Web server: HTTPS only"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "HTTPS from the internet"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTPS for updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "driftguard-web" }
}

resource "aws_security_group" "admin" {
  name        = "driftguard-admin"
  description = "Administration: SSH from the internal network only"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "SSH from the administrators network"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  egress {
    description = "HTTPS for updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "driftguard-admin" }
}
