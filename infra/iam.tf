# Who may use these roles: EC2 servers in the web and app tiers (added in FYP2)
locals {
  ec2_trust = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# ---------- Roles ----------

resource "aws_iam_role" "web" {
  name               = "fyp-${var.environment}-web-role"
  assume_role_policy = local.ec2_trust
  tags               = { Name = "fyp-${var.environment}-web-role", Tier = "web" }
}

resource "aws_iam_role" "app" {
  name               = "fyp-${var.environment}-app-role"
  assume_role_policy = local.ec2_trust
  tags               = { Name = "fyp-${var.environment}-app-role", Tier = "app" }
}

# ---------- Permissions (R2 / CIS 2.14) ----------

# Web tier: secured = read static files only; baseline = everything in S3
resource "aws_iam_policy" "web" {
  name = "fyp-${var.environment}-web-policy"
  policy = local.is_baseline ? jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }]
    }) : jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "${aws_s3_bucket.data.arn}/static/*"
    }]
  })
  tags = { Name = "fyp-${var.environment}-web-policy", Tier = "web" }
}

# App tier: secured = read/write its own folder; baseline = all of S3 and RDS
resource "aws_iam_policy" "app" {
  name = "fyp-${var.environment}-app-policy"
  policy = local.is_baseline ? jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:*", "rds:*"], Resource = "*" }]
    }) : jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:PutObject"]
      Resource = "${aws_s3_bucket.data.arn}/app/*"
    }]
  })
  tags = { Name = "fyp-${var.environment}-app-policy", Tier = "app" }
}

resource "aws_iam_role_policy_attachment" "web" {
  role       = aws_iam_role.web.name
  policy_arn = aws_iam_policy.web.arn
}

resource "aws_iam_role_policy_attachment" "app" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.app.arn
}