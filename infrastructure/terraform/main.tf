data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_vpc" "main" {
  cidr_block           = "10.27.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.27.1.0/24"
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "web" {
  name_prefix = "cloudshield-web-"
  description = "Public web ingress for Caddy and optional restricted SSH"
  vpc_id      = aws_vpc.main.id
}

resource "aws_vpc_security_group_ingress_rule" "web" {
  for_each          = toset(["80", "443"])
  security_group_id = aws_security_group.web.id
  ip_protocol       = "tcp"
  from_port         = tonumber(each.key)
  to_port           = tonumber(each.key)
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  count             = var.ssh_cidr == null ? 0 : 1
  security_group_id = aws_security_group.web.id
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = var.ssh_cidr
}

resource "aws_vpc_security_group_egress_rule" "tcp" {
  for_each          = toset(["80", "443", "465", "587"])
  security_group_id = aws_security_group.web.id
  ip_protocol       = "tcp"
  from_port         = tonumber(each.key)
  to_port           = tonumber(each.key)
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_cloudwatch_log_group" "services" {
  name              = "/cloudshield/services"
  retention_in_days = 14
}

resource "aws_iam_role" "host" {
  name_prefix = "cloudshield-host-"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

data "aws_partition" "current" {}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.host.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "telemetry" {
  name = "cloudshield-telemetry-and-reports"
  role = aws_iam_role.host.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      { Effect = "Allow", Action = ["cloudwatch:PutMetricData"], Resource = "*",
      Condition = { StringEquals = { "cloudwatch:namespace" = "CloudShield" } } },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.services.arn}:log-stream:*" },
      ], var.reports_bucket_name == null ? [] : [
      { Effect = "Allow", Action = ["s3:PutObject"], Resource = "${aws_s3_bucket.reports[0].arn}/reports/*",
      Condition = { StringEquals = { "s3:x-amz-server-side-encryption" = "AES256" } } }
    ])
  })
}

resource "aws_iam_instance_profile" "host" {
  name_prefix = "cloudshield-host-"
  role        = aws_iam_role.host.name
}

resource "aws_instance" "host" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.web.id]
  iam_instance_profile        = aws_iam_instance_profile.host.name
  associate_public_ip_address = true
  key_name                    = var.key_name
  user_data                   = file("${path.module}/cloud-init.sh")

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 2
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 24
    encrypted             = true
    delete_on_termination = true
  }

  credit_specification {
    cpu_credits = "standard"
  }

  lifecycle {
    precondition {
      condition     = var.ssh_cidr == null || var.key_name != null
      error_message = "Set key_name to an existing EC2 key pair when enabling SSH."
    }
  }
}

resource "aws_s3_bucket" "reports" {
  count  = var.reports_bucket_name == null ? 0 : 1
  bucket = var.reports_bucket_name
}

resource "aws_s3_bucket_public_access_block" "reports" {
  count                   = length(aws_s3_bucket.reports)
  bucket                  = aws_s3_bucket.reports[count.index].id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  count  = length(aws_s3_bucket.reports)
  bucket = aws_s3_bucket.reports[count.index].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "deny_insecure_reports" {
  count  = length(aws_s3_bucket.reports)
  bucket = aws_s3_bucket.reports[count.index].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect   = "Deny", Principal = "*", Action = "s3:*",
        Resource = [aws_s3_bucket.reports[count.index].arn, "${aws_s3_bucket.reports[count.index].arn}/*"],
      Condition = { Bool = { "aws:SecureTransport" = "false" } } }
    ]
  })
}

resource "aws_s3_bucket_lifecycle_configuration" "reports" {
  count  = length(aws_s3_bucket.reports)
  bucket = aws_s3_bucket.reports[count.index].id
  rule {
    id     = "expire-reports"
    status = "Enabled"
    filter {
      prefix = "reports/"
    }
    expiration {
      days = 30
    }
  }
}
