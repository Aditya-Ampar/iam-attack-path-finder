# Seeded flaws. Each maps to one attack path the tool must find.
#   P1  dev-user            iam:CreatePolicyVersion on its own policy       -> admin
#   P2  app-deployer        iam:PassRole * + ec2:RunInstances, admin profile -> admin
#   P3  rpcchat-instance-role -> backup-role -> ops-admin (two-hop chain)    -> admin
#   P4  ci-role             iam:AttachRolePolicy on *                       -> admin
# Controls (must produce NO findings): clean-reader, iamfinder-collector.

locals {
  admin_policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
  root_arn         = "arn:aws:iam::${local.account_id}:root"
}

# ---------------------------------------------------------------- P1
resource "aws_iam_user" "dev_user" {
  name = "dev-user"
}

resource "aws_iam_policy" "dev_user_policy" {
  name        = "dev-user-policy"
  description = "Lab P1: lets dev-user rewrite this very policy."
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "HarmlessReads"
        Effect   = "Allow"
        Action   = ["s3:ListAllMyBuckets", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions"]
        Resource = "*"
      },
      {
        Sid    = "SeededFlawP1"
        Effect = "Allow"
        Action = ["iam:CreatePolicyVersion"]
        # Built from the account id (not aws_iam_policy.*.arn) to avoid a self-reference cycle.
        Resource = "arn:aws:iam::${local.account_id}:policy/dev-user-policy"
      }
    ]
  })
}

resource "aws_iam_user_policy_attachment" "dev_user" {
  user       = aws_iam_user.dev_user.name
  policy_arn = aws_iam_policy.dev_user_policy.arn
}

# ---------------------------------------------------------------- P2
resource "aws_iam_role" "app_deployer" {
  name = "app-deployer"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = local.root_arn }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "app_deployer" {
  name = "deployer"
  role = aws_iam_role.app_deployer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "SeededFlawP2PassRole", Effect = "Allow", Action = "iam:PassRole", Resource = "*" },
      { Sid = "Launch", Effect = "Allow", Action = ["ec2:RunInstances", "ec2:Describe*"], Resource = "*" }
    ]
  })
}

# The admin-capable role that P2 abuses (an instance profile an unprivileged deployer can pass).
resource "aws_iam_role" "admin_ec2" {
  name = "admin-ec2-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "admin_ec2" {
  role       = aws_iam_role.admin_ec2.name
  policy_arn = local.admin_policy_arn
}

resource "aws_iam_instance_profile" "admin_ec2" {
  name = "admin-ec2-profile"
  role = aws_iam_role.admin_ec2.name
}

# ---------------------------------------------------------------- P3
resource "aws_iam_role" "rpcchat_instance" {
  name = "rpcchat-instance-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_instance_profile" "rpcchat" {
  name = "rpcchat-instance-profile"
  role = aws_iam_role.rpcchat_instance.name
}

resource "aws_iam_role_policy" "rpcchat_s3" {
  name = "s3-backup-access"
  role = aws_iam_role.rpcchat_instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.backups.arn, "${aws_s3_bucket.backups.arn}/*"]
    }]
  })
}

resource "aws_iam_role_policy" "rpcchat_assume_backup" {
  name = "assume-backup-role"
  role = aws_iam_role.rpcchat_instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Sid = "SeededFlawP3Hop1", Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.backup.arn }]
  })
}

resource "aws_iam_role" "backup" {
  name = "backup-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = aws_iam_role.rpcchat_instance.arn }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "backup_s3" {
  name = "backup-s3"
  role = aws_iam_role.backup.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:*", Resource = [aws_s3_bucket.backups.arn, "${aws_s3_bucket.backups.arn}/*"] }]
  })
}

resource "aws_iam_role_policy" "backup_assume_ops" {
  name = "assume-ops-admin"
  role = aws_iam_role.backup.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Sid = "SeededFlawP3Hop2", Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.ops_admin.arn }]
  })
}

resource "aws_iam_role" "ops_admin" {
  name = "ops-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = aws_iam_role.backup.arn }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "ops_admin" {
  role       = aws_iam_role.ops_admin.name
  policy_arn = local.admin_policy_arn
}

# ---------------------------------------------------------------- P4
resource "aws_iam_role" "ci" {
  name = "ci-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = local.root_arn }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "ci" {
  name = "ci"
  role = aws_iam_role.ci.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Sid = "SeededFlawP4", Effect = "Allow", Action = "iam:AttachRolePolicy", Resource = "*" },
      { Effect = "Allow", Action = "sts:GetCallerIdentity", Resource = "*" }
    ]
  })
}

# ---------------------------------------------------------------- Controls
# Clean principal: read-only on the backup bucket via a group. Must produce NO findings.
resource "aws_iam_user" "clean_reader" {
  name = "clean-reader"
}

resource "aws_iam_group" "chat_readers" {
  name = "chat-readers"
}

resource "aws_iam_group_membership" "chat_readers" {
  name  = "chat-readers-membership"
  group = aws_iam_group.chat_readers.name
  users = [aws_iam_user.clean_reader.name]
}

resource "aws_iam_group_policy" "chat_readers" {
  name  = "read-backups"
  group = aws_iam_group.chat_readers.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.backups.arn, "${aws_s3_bucket.backups.arn}/*"]
    }]
  })
}

# Read-only identity for the collector. Create its access key by hand (see docs/lab.md)
# so the secret never lands in terraform.tfstate.
resource "aws_iam_user" "collector" {
  name = "iamfinder-collector"
}

resource "aws_iam_user_policy" "collector" {
  name = "collector-read"
  user = aws_iam_user.collector.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "iam:GetAccountAuthorizationDetails",
        "iam:ListMFADevices",
        "ec2:DescribeInstances",
        "ec2:DescribeSecurityGroups"
      ]
      Resource = "*"
    }]
  })
}
