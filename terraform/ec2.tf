# RPCChat host: an internet-facing EC2 instance whose role starts the P3 chain.

data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
  filter {
    name   = "default-for-az"
    values = ["true"]
  }
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_security_group" "rpcchat" {
  name        = "${var.name_prefix}-sg"
  description = "RPCChat lab host"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "RPCChat"
    from_port   = var.rpcchat_port
    to_port     = var.rpcchat_port
    protocol    = "tcp"
    cidr_blocks = [var.ingress_cidr]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "rpcchat" {
  ami                         = data.aws_ssm_parameter.al2023.value
  instance_type               = var.instance_type
  subnet_id                   = sort(data.aws_subnets.default.ids)[0]
  vpc_security_group_ids      = [aws_security_group.rpcchat.id]
  iam_instance_profile        = aws_iam_instance_profile.rpcchat.name
  associate_public_ip_address = true

  metadata_options {
    http_tokens = "required" # IMDSv2 only
  }

  root_block_device {
    encrypted   = true
    volume_size = 8
  }

  # Placeholder web server. Deploy the real RPCChat service on top of this host.
  user_data = <<-EOT
    #!/bin/bash
    mkdir -p /opt/rpcchat
    echo "RPCChat lab placeholder" > /opt/rpcchat/index.html
    cd /opt/rpcchat
    nohup python3 -m http.server ${var.rpcchat_port} > /var/log/rpcchat-placeholder.log 2>&1 &
  EOT

  tags = {
    Name = "rpcchat-host"
  }
}
