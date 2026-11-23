# =====================================================================
# PROJECT 1 - STEP 1: Turn on Microsoft Sentinel with Terraform
# ---------------------------------------------------------------------
# What this file builds (3 things, in order):
#   1. A resource group      -> the "folder" that holds everything
#   2. A Log Analytics workspace -> the "filing cabinet" where logs land
#   3. Sentinel onboarding   -> turns that filing cabinet into a SIEM
#
# Everyday comparison: you're renting a storage unit (resource group),
# putting a filing cabinet in it (workspace), then hiring a security
# guard to watch the cabinet (Sentinel).
#
# Lines starting with # are comments. Terraform ignores them.
# =====================================================================


# ---------------------------------------------------------------------
# BLOCK 1: Terraform settings
# Tells Terraform which "plugin" (provider) it needs to talk to Azure.
# ---------------------------------------------------------------------
terraform {
  # Use a reasonably recent Terraform so newer syntax works.
  required_version = ">= 1.5.0"

  required_providers {
    # "azurerm" is the nickname we'll use for the Azure plugin below.
    azurerm = {
      # Where to download the plugin from: HashiCorp's official registry.
      source = "hashicorp/azurerm"

      # "~> 4.0" means "any 4.x version, but not 5.0".
      version = "~> 4.0"
    }
  } # <- end of required_providers

  # Where Terraform keeps its memory (state): in Azure Storage,
  # shared by your laptop and GitHub Actions.
  backend "azurerm" {
    resource_group_name  = "rg-tfstate-lab"
    storage_account_name = "sttfstatee3u5oj"
    container_name       = "tfstate"
    key                  = "sentinel-lab.tfstate"
    use_azuread_auth     = true
  }
} # <- end of terraform

# ---------------------------------------------------------------------
# BLOCK 2: Provider settings
# Tells the Azure plugin WHICH subscription to build in.
# ---------------------------------------------------------------------
provider "azurerm" {
  # Required in azurerm 4.x. Leave it empty like this if you don't need
  # any special behavior. Without it, Terraform throws an error.
  features {}

  # Required in azurerm 4.x. Points Terraform at your subscription.
  # We read it from a variable (Block 3) so the real ID never gets
  # typed into the code you'll publish on GitHub.
  subscription_id = var.subscription_id
}


# ---------------------------------------------------------------------
# BLOCK 3: Variables (the "blanks" you fill in)
# ---------------------------------------------------------------------
variable "subscription_id" {
  # Shown to you when Terraform asks for the value.
  description = "Your Azure subscription ID (az account show --query id -o tsv)"

  # It's text, so the type is string.
  type = string

  # Hides the value in Terraform's screen output. Good habit for IDs.
  sensitive = true
}

variable "location" {
  description = "Azure region to build in"
  type        = string

  # A default means Terraform won't ask; it just uses this.
  # Change it if you prefer a different region.
  default = "eastus"
}


# ---------------------------------------------------------------------
# BLOCK 4: Resource group (the storage unit)
# ---------------------------------------------------------------------
# Pattern for every resource:  resource "<TYPE>" "<YOUR_NICKNAME>" { }
#   TYPE     = what Azure thing to make (fixed name from the provider)
#   NICKNAME = what YOU call it inside this code (only Terraform sees it)
resource "azurerm_resource_group" "sentinel" {
  # The real name you'll see in the Azure portal.
  # "rg-" prefix is a common naming convention for resource groups.
  name = "rg-sentinel-lab"

  # Which region. "var.location" means "use the location variable".
  location = var.location

  # Tags are labels. They make it easy to find and clean up lab stuff,
  # and they look professional in a portfolio.
  tags = {
    project    = "sentinel-detection-as-code"
    managed_by = "terraform"
  }
}


# ---------------------------------------------------------------------
# BLOCK 5: Log Analytics workspace (the filing cabinet)
# Sentinel can't exist without one; it stores the logs Sentinel reads.
# ---------------------------------------------------------------------
resource "azurerm_log_analytics_workspace" "sentinel" {
  # Name shown in the portal. "law-" = Log Analytics Workspace.
  name = "law-sentinel-lab"

  # Put it in the SAME region and resource group as Block 4.
  # "azurerm_resource_group.sentinel.location" reads:
  #   "go to the resource group I nicknamed 'sentinel' and grab its location".
  # This reference also tells Terraform: build the resource group FIRST.
  location            = azurerm_resource_group.sentinel.location
  resource_group_name = azurerm_resource_group.sentinel.name

  # The pricing plan. PerGB2018 = pay per GB of data ingested.
  # It's the standard plan used for Sentinel workspaces.
  sku = "PerGB2018"

  # How many days logs are kept. 30 keeps lab costs low.
  retention_in_days = 30

  # Same labels as before.
  tags = azurerm_resource_group.sentinel.tags
}


# ---------------------------------------------------------------------
# BLOCK 6: Turn on Sentinel (hire the security guard)
# ---------------------------------------------------------------------
resource "azurerm_sentinel_log_analytics_workspace_onboarding" "sentinel" {
  # The only thing it needs: WHICH workspace to turn Sentinel on for.
  # ".id" is the workspace's full Azure address (a long /subscriptions/... path).
  workspace_id = azurerm_log_analytics_workspace.sentinel.id
}


# ---------------------------------------------------------------------
# BLOCK 7: Outputs (what Terraform prints when it's done)
# ---------------------------------------------------------------------
output "workspace_name" {
  description = "Name of the workspace Sentinel is running on"
  value       = azurerm_log_analytics_workspace.sentinel.name
}

output "workspace_id" {
  description = "Full Azure ID of the workspace (you'll need it in Step 2 for analytics rules)"
  value       = azurerm_sentinel_log_analytics_workspace_onboarding.sentinel.workspace_id
}