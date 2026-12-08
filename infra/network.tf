# Pick the first two Availability Zones in the region
data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  azs            = slice(data.aws_availability_zones.available.names, 0, 2)
  public_cidrs   = ["10.0.1.0/24", "10.0.2.0/24"]
  private_cidrs  = ["10.0.11.0/24", "10.0.12.0/24"]
  isolated_cidrs = ["10.0.21.0/24", "10.0.22.0/24"]
}

# ---------- Subnets (2 per tier) ----------

resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = local.public_cidrs[count.index]
  availability_zone = local.azs[count.index]

  # C2: baseline gives servers a public IP automatically; secured does not
  map_public_ip_on_launch = var.environment == "baseline"

  tags = {
    Name = "fyp-${var.environment}-public-${count.index + 1}"
    Tier = "web"
  }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = local.private_cidrs[count.index]
  availability_zone = local.azs[count.index]

  tags = {
    Name = "fyp-${var.environment}-private-${count.index + 1}"
    Tier = "app"
  }
}

resource "aws_subnet" "isolated" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = local.isolated_cidrs[count.index]
  availability_zone = local.azs[count.index]

  tags = {
    Name = "fyp-${var.environment}-isolated-${count.index + 1}"
    Tier = "database"
  }
}

# ---------- Internet gateway ----------

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "fyp-${var.environment}-igw"
    Tier = "network"
  }
}

# ---------- Route tables ----------

# Public: send internet traffic (0.0.0.0/0) to the internet gateway
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = {
    Name = "fyp-${var.environment}-public-rt"
    Tier = "web"
  }
}

# Private: no internet route yet (NAT gateway is off by default)
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "fyp-${var.environment}-private-rt"
    Tier = "app"
  }
}

# Isolated: never has an internet route
resource "aws_route_table" "isolated" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "fyp-${var.environment}-isolated-rt"
    Tier = "database"
  }
}

# ---------- Connect each subnet to its route table ----------

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_route_table_association" "isolated" {
  count          = 2
  subnet_id      = aws_subnet.isolated[count.index].id
  route_table_id = aws_route_table.isolated.id
}