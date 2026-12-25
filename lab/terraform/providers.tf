terraform {
  required_version = "~> 1.17.0"

  required_providers {
    # Do not raise this version without checking the hosts it contacts. From 6.23.0 the
    # provider reads bucket tags through "S3 Control", an address that cannot be local.
    aws = {
      source  = "hashicorp/aws"
      version = "6.22.1"
    }
  }

  # DriftGuard gives the path of the state file. It is never stored in git.
  backend "local" {}
}

# The four services of the lab go to the local emulator. The fake keys are written here on
# purpose: even on a computer with a real AWS profile, Terraform cannot sign a valid request.
provider "aws" {
  region                      = var.region
  access_key                  = "testing"
  secret_key                  = "testing"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  max_retries                 = 3 # an address that does not answer must fail quickly
  s3_use_path_style           = true

  endpoints {
    ec2 = var.aws_endpoint
    iam = var.aws_endpoint
    s3  = var.aws_endpoint
    sts = var.aws_endpoint
  }

  default_tags {
    tags = {
      Project   = "driftguard-lab"
      ManagedBy = "terraform"
    }
  }
}
