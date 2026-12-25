resource "aws_vpc" "lab" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "driftguard-lab" }
}

# AWS creates this group in every network and it cannot be deleted. Here it is closed: no rule.
# Without this block, Terraform would not see an SSH port that somebody opens in it. The two
# empty lists are important: without them, Terraform would see the port but not close it.
resource "aws_default_security_group" "lab" {
  vpc_id  = aws_vpc.lab.id
  ingress = []
  egress  = []

  tags = { Name = "driftguard-default-closed" }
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
