# =====================================================================
# AWS LAB - the project the PIPELINE deploys (ships in PR #1)
# ---------------------------------------------------------------------
# WHERE THIS GOES: multicloud-lab/01-aws-detection/main.tf (new folder)
#
# This file only holds the SETUP: which plugin, which region, and where
# Terraform keeps its memory. The actual resources live in:
#   baseline.tf   -> CloudTrail + GuardDuty (PR #1)
#   detections.tf -> your IAM detection + email alert (PR #2)
#
# Remember the drawer rule: Terraform reads EVERY .tf file in this
# folder together. File names are just for tidiness.
#
# DIFFERENCE FROM AZURE: we built the state bucket FIRST (bootstrap),
# so this project starts life with remote state. No migrate-state step!
# =====================================================================

terraform {
  # 1.10+ is required for use_lockfile (S3's built-in locking).
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Where Terraform keeps its memory: the S3 bucket from the bootstrap.
  # Backend settings can't use variables, so paste the real bucket name
  # from the bootstrap output (state_bucket_name). It's not a secret.
  backend "s3" {
    bucket       = "tfstate-lab-020048087105"        # e.g. tfstate-lab-123456789012
    key          = "aws-detection/terraform.tfstate" # this project's file in the bucket
    region       = "us-east-1"
    encrypt      = true # encrypt the state file at rest
    use_lockfile = true # S3's built-in lock: stops two runs editing state at once
  }
}

provider "aws" {
  # IAM events only show up in us-east-1, so the whole lab lives here.
  region = "us-east-1"
  # Login: on your laptop it's `aws configure`/`aws sso login`;
  # in GitHub it's the OIDC role from the bootstrap. Never keys in code.
}

# Your account number, looked up instead of typed.
data "aws_caller_identity" "current" {}