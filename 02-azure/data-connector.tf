# =====================================================================
# PROJECT 1 - STEP 3a: Send the Azure Activity log into Sentinel
# ---------------------------------------------------------------------
# WHERE THIS GOES: 02-azure/data-connector.tf (a NEW file next to main.tf)
# Terraform reads every .tf file in the folder together, so splitting
# things into separate files is just for tidiness.
#
# WHAT IT DOES: The Activity log records every change anyone makes in
# your subscription (who created what, who deleted what, who granted
# whom access). Right now that log only lives in Azure Monitor.
# This "diagnostic setting" copies it into your Sentinel workspace,
# where it shows up as the AzureActivity table you can query with KQL.
#
# Everyday comparison: the building already has a visitor sign-in book
# at the front desk. This hands a copy of every page to your security
# guard (Sentinel) so they can actually read it.
# =====================================================================

resource "azurerm_monitor_diagnostic_setting" "activity_to_sentinel" {
  # Name shown in Azure Monitor > Activity log > Export Activity Logs.
  name = "activity-log-to-sentinel"

  # WHAT to collect from: the whole subscription.
  # A subscription's ID is "/subscriptions/<id>", so we build it from
  # the variable you already have (no ID typed into the code).
  target_resource_id = "/subscriptions/${var.subscription_id}"

  # WHERE to send it: your Sentinel workspace from main.tf.
  log_analytics_workspace_id = azurerm_log_analytics_workspace.sentinel.id

  # WHICH kinds of Activity log entries to send.
  # Each enabled_log block turns one category on.

  # Administrative = create / update / delete actions and role
  # assignments. This is the one your first detection needs.
  enabled_log {
    category = "Administrative"
  }

  # Security = alerts raised by Microsoft Defender for Cloud.
  enabled_log {
    category = "Security"
  }

  # Policy = Azure Policy decisions (allowed / denied / audited).
  enabled_log {
    category = "Policy"
  }

  # Alert = Azure Monitor alerts that fired.
  enabled_log {
    category = "Alert"
  }
}
