terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.23"
    }
  }
}

provider "aws" {
  region  = "us-east-2"
  profile = "bianca"
}

resource "aws_s3_bucket" "lab" {
  bucket_prefix = "bianca-lab-"
  force_destroy = true
}
resource "aws_s3_bucket_public_access_block" "lab" {
  bucket                  = aws_s3_bucket.lab.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

output "bucket_name" {
  value = aws_s3_bucket.lab.bucket
}