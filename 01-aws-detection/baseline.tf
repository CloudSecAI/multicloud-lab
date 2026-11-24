# =====================================================================
# AWS LAB - BASELINE: give the account "eyes" (ships in PR #1)
# ---------------------------------------------------------------------
# WHERE THIS GOES: multicloud-lab/01-aws-detection/baseline.tf
#
# Builds:
#   1. Account-wide S3 Block Public Access
#   2. A private, encrypted, versioned S3 bucket for CloudTrail logs
#   3. A bucket policy that lets ONLY your trail write there
#   4. CloudTrail: records every API call in every region
#   5. GuardDuty: AWS's managed threat detector
#
# AZURE TRANSLATION:
#   Azure Activity log          -> CloudTrail
#   Diagnostic setting          -> the trail + its S3 bucket
#   (Defender-style detections) -> GuardDuty
#
# WHY CLOUDTRAIL MATTERS FOR YOUR DETECTION: AWS only sends
# "AWS API Call via CloudTrail" events to EventBridge when a trail is
# logging. No trail = your detection in PR #2 would never see anything.
# =====================================================================

locals {
  trail_name = "lab-trail"
  # The trail's address, built by hand because the bucket policy
  # needs it BEFORE the trail exists.
  trail_arn = "arn:aws:cloudtrail:us-east-1:${data.aws_caller_identity.current.account_id}:trail/${local.trail_name}"

  tags = {
    project    = "aws-detection-as-code"
    managed_by = "terraform"
  }
}

# --- 1. Master switch: no bucket in this account can go public -------
resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# --- 2. The bucket where CloudTrail logs are stored ------------------
resource "aws_s3_bucket" "trail_logs" {
  bucket = "cloudtrail-logs-${data.aws_caller_identity.current.account_id}"

  # LAB ONLY: lets the bucket be deleted even with logs in it.
  force_destroy = true

  tags = local.tags
}

resource "aws_s3_bucket_public_access_block" "trail_logs" {
  bucket                  = aws_s3_bucket.trail_logs.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# Old versions survive if someone tries to overwrite logs to hide tracks.
resource "aws_s3_bucket_versioning" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# --- 3. Bucket policy: only YOUR trail may write here ----------------
resource "aws_s3_bucket_policy" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # CloudTrail checks the bucket's permissions before writing.
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail_logs.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        # CloudTrail writes log files into AWSLogs/<account>/.
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail_logs.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.trail_logs]
}

# --- 4. CloudTrail: the security camera ------------------------------
resource "aws_cloudtrail" "main" {
  name           = local.trail_name
  s3_bucket_name = aws_s3_bucket.trail_logs.id

  is_multi_region_trail         = true # every region, not just us-east-1
  include_global_service_events = true # include IAM (global) events
  enable_log_file_validation    = true # tamper-evident fingerprints for DFIR

  depends_on = [aws_s3_bucket_policy.trail_logs]
  tags       = local.tags
}

# --- 5. GuardDuty: the guard watching the footage --------------------
resource "aws_guardduty_detector" "main" {
  enable = true
  tags   = local.tags
}