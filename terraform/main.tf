# IAM Attack Path Finder lab: DELIBERATELY over-permissioned IAM.
# Use a dedicated AWS account. Run `terraform destroy` when you are not testing.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region  = var.region
  profile = var.aws_profile

  default_tags {
    tags = {
      Project     = "iam-attack-path-finder"
      Environment = "lab"
      Purpose     = "deliberately-vulnerable"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  bucket     = "${var.name_prefix}-backups-${local.account_id}"
}

variable "region" {
  description = "AWS region for the lab."
  type        = string
  default     = "us-east-1"
}

variable "aws_profile" {
  description = "AWS CLI profile Terraform uses. It needs admin rights in the LAB account."
  type        = string
  default     = "lab-admin"
}

variable "name_prefix" {
  description = "Prefix for non-IAM resources. IAM names are fixed because the tool's tests and docs rely on them."
  type        = string
  default     = "rpcchat-lab"
}

variable "budget_email" {
  description = "Email that receives the budget alert."
  type        = string
}

variable "budget_limit_usd" {
  description = "Monthly cost budget in USD."
  type        = number
  default     = 10
}

variable "rpcchat_port" {
  description = "Port the RPCChat service listens on."
  type        = number
  default     = 8080
}

variable "ingress_cidr" {
  description = "Who can reach the RPCChat port. 0.0.0.0/0 makes the host internet-facing on purpose (raises the exposure score)."
  type        = string
  default     = "0.0.0.0/0"
}

variable "instance_type" {
  type    = string
  default = "t3.micro"
}
