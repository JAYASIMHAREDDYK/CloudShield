variable "region" {
  type    = string
  default = "us-east-1"
}

variable "instance_type" {
  type    = string
  default = "t3.small"
}

variable "ssh_cidr" {
  type        = string
  default     = null
  description = "Optional administrator IPv4 CIDR for SSH. Leave null to use Session Manager."
  validation {
    condition     = var.ssh_cidr == null ? true : can(cidrnetmask(var.ssh_cidr)) && var.ssh_cidr != "0.0.0.0/0"
    error_message = "SSH requires a restricted IPv4 CIDR."
  }
}

variable "key_name" {
  type        = string
  default     = null
  description = "Existing EC2 key pair if SSH is enabled."
}

variable "reports_bucket_name" {
  type        = string
  default     = null
  description = "Optional globally unique S3 bucket name. Null disables report storage."
}
