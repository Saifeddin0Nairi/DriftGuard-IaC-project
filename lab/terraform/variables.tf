variable "aws_endpoint" {
  description = "Address of the local AWS emulator"
  type        = string
  default     = "http://127.0.0.1:5000"

  # Second lock: DriftGuard checks this too, but plain "terraform apply" must also refuse.
  validation {
    condition     = can(regex("^http://(127\\.0\\.0\\.1|localhost):[0-9]{1,5}$", var.aws_endpoint))
    error_message = "This lab only works with an AWS emulator on this computer, for example http://127.0.0.1:5000."
  }
}

variable "region" {
  description = "AWS region name used in the lab"
  type        = string
  default     = "eu-west-3"
}

variable "admin_cidr" {
  description = "Network of the administrators, the only one allowed to use SSH"
  type        = string
  default     = "10.20.0.0/24"
}

variable "bucket_name" {
  description = "Name of the private bucket"
  type        = string
  default     = "driftguard-lab-reports"
}
