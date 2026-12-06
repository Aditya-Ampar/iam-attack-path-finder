# Backup bucket for chat.db and logs. Read by the RPCChat instance role.

resource "aws_s3_bucket" "backups" {
  bucket        = local.bucket
  force_destroy = true # lab only: lets `terraform destroy` remove it even when it holds objects
}

resource "aws_s3_bucket_public_access_block" "backups" {
  bucket                  = aws_s3_bucket.backups.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "backups" {
  bucket = aws_s3_bucket.backups.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_object" "chat_db" {
  bucket  = aws_s3_bucket.backups.id
  key     = "backups/chat.db"
  content = "placeholder for the RPCChat chat.db backup"
}

resource "aws_s3_object" "logs" {
  bucket  = aws_s3_bucket.backups.id
  key     = "logs/README.txt"
  content = "RPCChat log archive placeholder"
}
