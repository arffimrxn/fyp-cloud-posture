locals {
  is_baseline = var.environment == "baseline"
}

# ---------- One security group per tier ----------

resource "aws_security_group" "web" {
  name        = "fyp-${var.environment}-web-sg"
  description = "Web tier"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "fyp-${var.environment}-web-sg", Tier = "web" }
}

resource "aws_security_group" "app" {
  name        = "fyp-${var.environment}-app-sg"
  description = "Application tier"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "fyp-${var.environment}-app-sg", Tier = "app" }
}

resource "aws_security_group" "db" {
  name        = "fyp-${var.environment}-db-sg"
  description = "Database tier"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "fyp-${var.environment}-db-sg", Tier = "database" }
}

# ---------- Rules in BOTH variants ----------

# Web: HTTPS from the internet (normal for a public website)
resource "aws_vpc_security_group_ingress_rule" "web_https" {
  security_group_id = aws_security_group.web.id
  description       = "HTTPS from the internet"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

# App: port 8080 only from the web tier's security group
resource "aws_vpc_security_group_ingress_rule" "app_from_web" {
  security_group_id            = aws_security_group.app.id
  description                  = "App traffic from the web tier"
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  referenced_security_group_id = aws_security_group.web.id
}

# Outbound: allow all, for each tier
resource "aws_vpc_security_group_egress_rule" "all_out" {
  count             = 3
  security_group_id = [aws_security_group.web.id, aws_security_group.app.id, aws_security_group.db.id][count.index]
  description       = "All outbound"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# ---------- Database: the variants differ ----------

# Secured (C3): MySQL only from the app tier's security group
resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  count                        = local.is_baseline ? 0 : 1
  security_group_id            = aws_security_group.db.id
  description                  = "MySQL from the app tier only"
  ip_protocol                  = "tcp"
  from_port                    = 3306
  to_port                      = 3306
  referenced_security_group_id = aws_security_group.app.id
}

# Baseline: MySQL from anywhere in the VPC
resource "aws_vpc_security_group_ingress_rule" "db_from_vpc" {
  count             = local.is_baseline ? 1 : 0
  security_group_id = aws_security_group.db.id
  description       = "MySQL from the whole VPC"
  ip_protocol       = "tcp"
  from_port         = 3306
  to_port           = 3306
  cidr_ipv4         = "10.0.0.0/16"
}

# ---------- Baseline only: SSH open to the world (R13 / CIS 6.3 and 6.4) ----------

resource "aws_vpc_security_group_ingress_rule" "ssh_any_ipv4" {
  count             = local.is_baseline ? 2 : 0
  security_group_id = [aws_security_group.web.id, aws_security_group.app.id][count.index]
  description       = "SSH from anywhere (IPv4)"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "ssh_any_ipv6" {
  count             = local.is_baseline ? 2 : 0
  security_group_id = [aws_security_group.web.id, aws_security_group.app.id][count.index]
  description       = "SSH from anywhere (IPv6)"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv6         = "::/0"
}