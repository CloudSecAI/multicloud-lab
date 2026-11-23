# =====================================================================
# PROJECT 1 - STEP 3b: Your first detection, written as code
# ---------------------------------------------------------------------
# WHERE THIS GOES: 02-azure/detections.tf (a NEW file next to main.tf)
#
# DON'T ADD THIS FILE UNTIL STEP 3a IS MERGED AND YOU CAN SEE DATA.
# Sentinel refuses to save a rule whose table doesn't exist yet, and
# the AzureActivity table only appears once logs start arriving.
#
# WHAT IT DETECTS: someone granting access (a new role assignment) in
# your subscription. Attackers who get in often give themselves or a
# backdoor account more access so they can stay. That's MITRE ATT&CK
# T1098 (Account Manipulation).
#
# Everyday comparison: an alarm that goes off whenever someone makes a
# new copy of a building key, so you can check it was supposed to happen.
# =====================================================================

resource "azurerm_sentinel_alert_rule_scheduled" "role_assignment_created" {
  # Internal ID for the rule (letters, numbers, dashes).
  name = "role-assignment-created"

  # Which Sentinel workspace the rule lives in. Pointing at the
  # onboarding resource also tells Terraform: only create this AFTER
  # Sentinel is turned on.
  log_analytics_workspace_id = azurerm_sentinel_log_analytics_workspace_onboarding.sentinel.workspace_id

  # What analysts see in the incident queue.
  display_name = "New Azure role assignment created"
  description  = "Fires when a role assignment is successfully created anywhere in the subscription. Review whether the grant was expected (T1098 Account Manipulation)."

  # How loud the alert is: Informational, Low, Medium, or High.
  severity = "Medium"

  # On by default. Set to false to pause the rule without deleting it.
  enabled = true

  # ---------------------------------------------------------------
  # The KQL query (your SOC skills, in code form).
  # <<-QUERY ... QUERY lets you write multiple lines as one string.
  # ---------------------------------------------------------------
  query = <<-QUERY
    AzureActivity
    // Role assignment writes = someone was GIVEN access
    | where OperationNameValue =~ "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"
    // Only count it if the change actually went through
    | where ActivityStatusValue =~ "Success"
    // Keep only the columns an analyst needs to triage
    | project TimeGenerated, Caller, CallerIpAddress, ResourceGroup, _ResourceId, CorrelationId
  QUERY

  # How often the rule runs, and how far back each run looks.
  # "PT1H" is ISO 8601 for "1 hour". Matching the two means no gaps
  # and no double-counting.
  query_frequency = "PT1H"
  query_period    = "PT1H"

  # Fire if the query returns MORE THAN 0 rows (i.e., any match).
  trigger_operator  = "GreaterThan"
  trigger_threshold = 0

  # MITRE ATT&CK mapping. Incidents inherit these, which is what
  # powers the MITRE coverage views in Sentinel.
  tactics    = ["Persistence", "PrivilegeEscalation"]
  techniques = ["T1098"]

  # ---------------------------------------------------------------
  # Entity mapping: tells Sentinel which columns are "things" it
  # should recognize, so they show up as clickable entities in the
  # incident (and link to other incidents about the same account/IP).
  # ---------------------------------------------------------------
  entity_mapping {
    entity_type = "Account"
    field_mapping {
      identifier  = "FullName" # the account's full name / UPN
      column_name = "Caller"   # the AzureActivity column holding it
    }
  }

  entity_mapping {
    entity_type = "IP"
    field_mapping {
      identifier  = "Address"
      column_name = "CallerIpAddress"
    }
  }
}
