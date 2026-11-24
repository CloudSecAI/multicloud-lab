# =====================================================================
# AWS LAB - YOUR DETECTION (ships in PR #2)
# ---------------------------------------------------------------------
# WHERE THIS GOES: multicloud-lab/01-aws-detection/detections.tf
# DON'T ADD THIS UNTIL PR #1 (baseline) IS MERGED. The detection needs
# CloudTrail already logging.
#
# WHAT IT DETECTS: someone granting IAM permissions (attaching or
# writing a policy, or adding a user to a group). Same idea as your
# Azure rule: MITRE ATT&CK T1098 (Account Manipulation).
#
# HOW IT WORKS (different from Sentinel!):
#   Sentinel:    stores logs, then a KQL query searches them on a schedule
#   EventBridge: watches events AS THEY HAPPEN and reacts to each match
#                (closer to Sentinel's NRT rules: no lookback window)
#
#   CloudTrail sees the API call -> EventBridge rule matches the pattern
#   -> sends it to an SNS topic -> SNS emails you.
#
# AZURE TRANSLATION:
#   Analytics rule (KQL)  -> EventBridge rule (event pattern)
#   Incident in Defender  -> email from SNS
# =====================================================================

# The email address alerts go to. Set by the ALERT_EMAIL GitHub secret
# (TF_VAR_alert_email in the workflow), so it never sits in the code.
variable "alert_email" {
  description = "Where security alerts are emailed"
  type        = string
  sensitive   = true
}

# --- 1. SNS topic: the "alert mailbox" -------------------------------
resource "aws_sns_topic" "security_alerts" {
  name = "security-alerts"
  tags = local.tags
}

# Let EventBridge (and ONLY this one rule) publish to the topic.
resource "aws_sns_topic_policy" "security_alerts" {
  arn = aws_sns_topic.security_alerts.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowEventBridgeRule"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.security_alerts.arn
      Condition = { ArnEquals = { "aws:SourceArn" = aws_cloudwatch_event_rule.iam_privilege_change.arn } }
    }]
  })
}

# Send the topic's messages to your inbox.
# AWS emails you a "Confirm subscription" link first. Click it,
# or no alerts will be delivered!
resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# --- 2. The detection rule (your "KQL", as an event pattern) ---------
resource "aws_cloudwatch_event_rule" "iam_privilege_change" {
  # (EventBridge rules are still named "cloudwatch_event_rule" in
  # Terraform. EventBridge used to be called CloudWatch Events.)
  name        = "detect-iam-privilege-change"
  description = "T1098 Account Manipulation: IAM permissions granted"

  # The pattern = what to match. Read it top to bottom like a KQL query:
  event_pattern = jsonencode({
    # from the IAM service...
    source = ["aws.iam"]
    # ...an API call recorded by CloudTrail...
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["iam.amazonaws.com"]
      # ...that GRANTS permissions (like "where OperationNameValue == ...")...
      eventName = [
        "AttachUserPolicy",
        "AttachRolePolicy",
        "AttachGroupPolicy",
        "PutUserPolicy",
        "PutRolePolicy",
        "PutGroupPolicy",
        "AddUserToGroup",
      ]
      # ...and SUCCEEDED (no errorCode). Same as your Azure "Success" filter.
      errorCode = [{ exists = false }]
    }
  })

  tags = local.tags
}

# --- 3. Wire the rule to the alert mailbox ---------------------------
resource "aws_cloudwatch_event_target" "to_sns" {
  rule      = aws_cloudwatch_event_rule.iam_privilege_change.name
  target_id = "security-alerts-email"
  arn       = aws_sns_topic.security_alerts.arn

  # Turn the raw event (a big JSON blob) into a readable email.
  # input_paths pulls fields out; input_template drops them into text.
  # (Like "project" in KQL: keep only what the analyst needs.)
  input_transformer {
    input_paths = {
      event  = "$.detail.eventName"
      caller = "$.detail.userIdentity.arn"
      ip     = "$.detail.sourceIPAddress"
      time   = "$.detail.eventTime"
    }
    input_template = "\"[T1098] IAM permissions granted. Event: <event> | By: <caller> | From IP: <ip> | At: <time>. Review whether this was expected.\""
  }
}