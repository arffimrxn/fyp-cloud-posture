variable "region" {
  description = "AWS region assigned to the account"
  type        = string
  default     = "ap-southeast-2"
}

variable "aws_profile" {
  description = "AWS CLI profile to use"
  type        = string
  default     = "fyp"
}

variable "environment" {
  description = "Which variant to deploy: secured or baseline"
  type        = string
  default     = "secured"

  validation {
    condition     = contains(["secured", "baseline"], var.environment)
    error_message = "environment must be either \"secured\" or \"baseline\"."
  }
}