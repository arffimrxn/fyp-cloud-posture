provider "aws" {
  region  = var.region
  profile = var.aws_profile

  default_tags {
    tags = {
      Project   = "fyp-cloud-posture"
      Variant   = var.environment
      ManagedBy = "terraform"
    }
  }
}