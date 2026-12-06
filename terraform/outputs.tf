output "lab_manifest" {
  description = "Exact names and ARNs the tool's tests and docs expect. Save with: terraform output -json lab_manifest > lab-manifest.json"
  value = {
    account_id = local.account_id
    region     = var.region
    users = {
      dev-user            = aws_iam_user.dev_user.arn
      clean-reader        = aws_iam_user.clean_reader.arn
      iamfinder-collector = aws_iam_user.collector.arn
    }
    groups = { chat-readers = aws_iam_group.chat_readers.arn }
    roles = {
      app-deployer          = aws_iam_role.app_deployer.arn
      admin-ec2-role        = aws_iam_role.admin_ec2.arn
      rpcchat-instance-role = aws_iam_role.rpcchat_instance.arn
      backup-role           = aws_iam_role.backup.arn
      ops-admin             = aws_iam_role.ops_admin.arn
      ci-role               = aws_iam_role.ci.arn
    }
    policies          = { dev-user-policy = aws_iam_policy.dev_user_policy.arn }
    instance_profiles = [aws_iam_instance_profile.admin_ec2.name, aws_iam_instance_profile.rpcchat.name]
    backup_bucket     = aws_s3_bucket.backups.bucket
    rpcchat_instance  = { id = aws_instance.rpcchat.id, public_ip = aws_instance.rpcchat.public_ip }
    internet_facing   = var.ingress_cidr == "0.0.0.0/0"
    expected_findings = {
      P1 = "user:dev-user -> ADMIN (IAM-001)"
      P2 = "role:app-deployer -> role:admin-ec2-role -> ADMIN (IAM-002)"
      P3 = "role:rpcchat-instance-role -> role:backup-role -> role:ops-admin -> ADMIN (IAM-004)"
      P4 = "role:ci-role -> ADMIN (IAM-003)"
    }
  }
}

output "destroy_reminder" {
  value = "This lab is deliberately exploitable. Run 'terraform destroy' when you are not testing."
}
