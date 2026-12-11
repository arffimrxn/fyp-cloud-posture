terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region  = "ap-southeast-2"
  profile = "fyp"
}

# Looks up your account number, so it isn't typed into the code
data "aws_caller_identity" "me" {}

# The role the scanner (and later Prowler) uses: it can read, never change
resource "aws_iam_role" "scanner" {
  name                 = "fyp-scanner-readonly"
  description          = "Read-only role for the posture scanner and Prowler"
  max_session_duration = 3600

  # Who may use this role: only identities in your own account
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = {
    Purpose   = "posture-scanner"
    ManagedBy = "terraform"
  }
}

# AWS's ready-made read-only security policy
resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.scanner.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

output "scanner_role_arn" {
  value = aws_iam_role.scanner.arn
}