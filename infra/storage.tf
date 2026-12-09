# Your AWS account ID, used to make the bucket name globally unique
data "aws_caller_identity" "current" {}

resource "aws_s3_bucket" "data" {
  bucket        = "fyp-${var.environment}-data-${data.aws_caller_identity.current.account_id}"
  force_destroy = true   # lets terraform destroy delete it even if files are inside
  tags          = { Name = "fyp-${var.environment}-data", Tier = "app" }
}

# R4 / CIS 3.1.4: Block Public Access (secured = on, baseline = off)
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = !local.is_baseline
  block_public_policy     = !local.is_baseline
  ignore_public_acls      = !local.is_baseline
  restrict_public_buckets = !local.is_baseline
}

# R3 / CIS 3.1.1: refuse plain HTTP (secured only)
resource "aws_s3_bucket_policy" "https_only" {
  count  = local.is_baseline ? 0 : 1
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.data]
}