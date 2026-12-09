# ---------- VPC flow logs (R10 / CIS 4.7): secured only ----------

# Where the logs are stored
resource "aws_cloudwatch_log_group" "flow" {
  count             = local.is_baseline ? 0 : 1
  name              = "/fyp/${var.environment}/vpc-flow-logs"
  retention_in_days = 1
  tags              = { Name = "fyp-${var.environment}-flow-logs", Tier = "network" }
}

# A role that lets the flow log service write into that log group
resource "aws_iam_role" "flow" {
  count = local.is_baseline ? 0 : 1
  name  = "fyp-${var.environment}-flow-logs-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = { Name = "fyp-${var.environment}-flow-logs-role", Tier = "network" }
}

# Least privilege: write only to this one log group
resource "aws_iam_role_policy" "flow" {
  count = local.is_baseline ? 0 : 1
  name  = "write-flow-logs"
  role  = aws_iam_role.flow[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = "${aws_cloudwatch_log_group.flow[0].arn}:*"
      },
      {
        Effect   = "Allow"
        Action   = ["logs:DescribeLogGroups"]
        Resource = "*"
      }
    ]
  })
}

# The flow log itself: record ALL traffic in the VPC
resource "aws_flow_log" "vpc" {
  count           = local.is_baseline ? 0 : 1
  vpc_id          = aws_vpc.main.id
  traffic_type    = "ALL"
  log_destination = aws_cloudwatch_log_group.flow[0].arn
  iam_role_arn    = aws_iam_role.flow[0].arn
  tags            = { Name = "fyp-${var.environment}-vpc-flow-log", Tier = "network" }
}