# Access for the hosted bridge to its file bucket, created next to the
# Qovery S3 blueprint (bucket grokbot-bridge-files): a rule that erases
# every object after one day, and an IAM user that can only read, write and
# delete objects in that one bucket. Its key reaches the app as variables.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type = string
}

variable "bucket_name" {
  type = string
}

variable "expire_days" {
  type    = number
  default = 1
}

data "aws_s3_bucket" "files" {
  bucket = var.bucket_name
}

# Files live 24 hours at most in the bridge; this is the safety net for
# anything it did not delete itself.
resource "aws_s3_bucket_lifecycle_configuration" "files" {
  bucket = data.aws_s3_bucket.files.id

  rule {
    id     = "expire-files"
    status = "Enabled"
    filter {}
    expiration {
      days = var.expire_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 1
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

resource "aws_iam_user" "bridge" {
  name = "grokbot-bridge-files"
  tags = { ManagedBy = "terraform", Service = "grokbot-bridge" }
}

resource "aws_iam_user_policy" "bridge" {
  name = "grokbot-bridge-files-objects"
  user = aws_iam_user.bridge.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:AbortMultipartUpload"]
      Resource = "${data.aws_s3_bucket.files.arn}/*"
    }]
  })
}

resource "aws_iam_access_key" "bridge" {
  user = aws_iam_user.bridge.name
}

output "files_bucket" {
  value = data.aws_s3_bucket.files.id
}

output "files_region" {
  value = var.region
}

output "files_access_key_id" {
  value = aws_iam_access_key.bridge.id
}

output "files_secret_access_key" {
  value     = aws_iam_access_key.bridge.secret
  sensitive = true
}
