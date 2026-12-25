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

# Every AWS call goes to the local emulator. The credentials are not here, not even
# fake ones: DriftGuard passes throwaway values through environment variables.
provider "aws" {
  region                      = var.region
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
