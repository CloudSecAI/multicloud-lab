# =====================================================================
# PROJECT 1 - STEP 2a: "Bootstrap" - set up what the pipeline needs
# ---------------------------------------------------------------------
# You run THIS folder from your laptop ONE time. It builds:
#   1. A storage account          -> a shared home for Terraform's "memory"
#                                    (state file), so your laptop AND GitHub
#                                    see the same thing
#   2. An Entra app registration  -> the identity GitHub Actions will use
#   3. Two federated credentials  -> "trust GitHub tokens from MY repo"
#                                    (one for pull requests, one for main)
#   4. Role assignments           -> what that identity is allowed to do
#
# Why a separate folder? The pipeline can't create its own login.
# Something has to build the "front door" first, and that's this folder.
#
# Everyday comparison: before a house-sitter can watch your place, you
# (1) put a shared notebook on the counter so you both know what's been
# done, (2) add their name to the building's guest list, and (3) decide
# which rooms they can enter. No key is ever handed over.
# =====================================================================


# ---------------------------------------------------------------------
# BLOCK 1: Terraform settings
# ---------------------------------------------------------------------
terraform {
  required_version = ">= 1.5.0"

  required_providers {
    # Builds Azure resources (storage, role assignments).
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }

    # Builds Entra ID (formerly Azure AD) objects: app registrations,
    # service principals, federated credentials. Separate plugin because
    # Entra is a different system from Azure Resource Manager.
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.0"
    }

    # Generates a random suffix so the storage account name is unique.
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }

  # NOTE: no backend block here on purpose. This folder keeps its state
  # on your laptop (it's the thing that CREATES the remote storage).
  # Its terraform.tfstate stays out of Git thanks to your .gitignore.
}


# ---------------------------------------------------------------------
# BLOCK 2: Providers
# ---------------------------------------------------------------------
provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

# azuread uses your `az login` session automatically. No settings needed.
provider "azuread" {}


# ---------------------------------------------------------------------
# BLOCK 3: Variables (Terraform will ask for these, or use a .tfvars file)
# ---------------------------------------------------------------------
variable "subscription_id" {
  description = "Your Azure subscription ID"
  type        = string
  sensitive   = true
}

variable "location" {
  description = "Azure region"
  type        = string
  default     = "eastus"
}

variable "github_owner" {
  description = "Your GitHub username (the part after github.com/)"
  type        = string
}

variable "github_repo" {
  description = "Repository name only, e.g. multicloud-lab"
  type        = string
}

# The two numbers below make the trust "immutable": even if someone later
# creates a repo with the same name, their tokens won't match yours.
# The setup guide shows how to look these up.
variable "github_owner_id" {
  description = "Numeric GitHub user ID (from the GitHub API)"
  type        = string
}

variable "github_repo_id" {
  description = "Numeric GitHub repository ID (from the GitHub API)"
  type        = string
}


# ---------------------------------------------------------------------
# BLOCK 4: Look up who you are
# ---------------------------------------------------------------------
# Reads your current login (tenant ID + your user's object ID) so we
# can give YOUR account access to the state storage too.
data "azurerm_client_config" "current" {}
data "azuread_client_config" "current" {}

locals {
  # GitHub's OIDC "subject" prefix in the immutable format:
  #   repo:<owner>@<owner_id>/<repo>@<repo_id>
  # Every token GitHub issues for your repo starts with this.
  github_subject_prefix = "repo:${var.github_owner}@${var.github_owner_id}/${var.github_repo}@${var.github_repo_id}"
}


# ---------------------------------------------------------------------
# BLOCK 5: Remote state storage (the shared notebook)
# ---------------------------------------------------------------------
resource "azurerm_resource_group" "tfstate" {
  # Kept separate from rg-sentinel-lab so destroying the lab never
  # deletes Terraform's memory of it.
  name     = "rg-tfstate-lab"
  location = var.location

  tags = {
    project    = "sentinel-detection-as-code"
    managed_by = "terraform"
    purpose    = "terraform-state"
  }
}

# 6 random lowercase letters/numbers, generated once and remembered.
resource "random_string" "suffix" {
  length  = 6
  upper   = false
  special = false
}

resource "azurerm_storage_account" "tfstate" {
  # Rules: 3-24 characters, lowercase letters and numbers only, and
  # unique across ALL of Azure. "st" = storage, plus the random suffix.
  name                = "sttfstate${random_string.suffix.result}"
  resource_group_name = azurerm_resource_group.tfstate.name
  location            = azurerm_resource_group.tfstate.location

  account_tier             = "Standard" # regular (not premium) storage; cheapest
  account_replication_type = "LRS"      # 3 copies in one datacenter; fine for a lab

  # Security settings auditors look for:
  min_tls_version                 = "TLS1_2" # refuse old, weak encryption
  https_traffic_only_enabled      = true     # no plain HTTP
  allow_nested_items_to_be_public = false    # no public containers, ever

  blob_properties {
    # Keeps old versions of the state file. If a run ever corrupts it,
    # you can roll back. Think "undo history" for Terraform's memory.
    versioning_enabled = true
  }

  tags = azurerm_resource_group.tfstate.tags
}

# A "folder" inside the storage account where state files live.
resource "azurerm_storage_container" "tfstate" {
  name                  = "tfstate"
  storage_account_id    = azurerm_storage_account.tfstate.id
  container_access_type = "private" # nobody can read it without permission
}

# Let YOUR user read/write state files using your Entra login
# (instead of the storage account's master key).
resource "azurerm_role_assignment" "me_state" {
  scope                = azurerm_storage_account.tfstate.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = data.azurerm_client_config.current.object_id
}


# ---------------------------------------------------------------------
# BLOCK 6: The identity GitHub Actions will use (the house-sitter)
# ---------------------------------------------------------------------
# An app registration is Entra's record of an application.
resource "azuread_application" "github" {
  display_name = "github-sentinel-pipeline"

  # Make you the owner so you can manage it later in the portal.
  owners = [data.azuread_client_config.current.object_id]
}

# The service principal is the app's "employee badge" inside your tenant.
# Role assignments are given to the badge, not the app record.
resource "azuread_service_principal" "github" {
  client_id = azuread_application.github.client_id
  owners    = [data.azuread_client_config.current.object_id]
}


# ---------------------------------------------------------------------
# BLOCK 7: Federated credentials (the guest list)
# ---------------------------------------------------------------------
# Each credential says: "If GitHub shows up with a token whose subject
# EXACTLY matches this, let it log in as the app above." No secret exists.

# Rule 1: pull requests (used to run `terraform plan`)
resource "azuread_application_federated_identity_credential" "pull_request" {
  application_id = azuread_application.github.id
  display_name   = "github-pull-request"
  description    = "terraform plan on pull requests"

  # Who issues the token: GitHub's official token service.
  issuer = "https://token.actions.githubusercontent.com"

  # Fixed value Microsoft requires for this kind of token exchange.
  audiences = ["api://AzureADTokenExchange"]

  # Only tokens from pull requests in YOUR repo match.
  subject = "${local.github_subject_prefix}:pull_request"
}

# Rule 2: pushes/merges to main (used to run `terraform apply`)
resource "azuread_application_federated_identity_credential" "main" {
  application_id = azuread_application.github.id
  display_name   = "github-main-branch"
  description    = "terraform apply on main"
  issuer         = "https://token.actions.githubusercontent.com"
  audiences      = ["api://AzureADTokenExchange"]

  # Only tokens from the main branch of YOUR repo match.
  subject = "${local.github_subject_prefix}:ref:refs/heads/main"
}


# ---------------------------------------------------------------------
# BLOCK 8: What the pipeline is allowed to do (which rooms)
# ---------------------------------------------------------------------
# Contributor on the subscription: the pipeline must be able to CREATE the
# resource group itself, which needs subscription-level rights.
# Portfolio talking point: in a real company you'd narrow this
# (e.g. a dedicated subscription, or a custom role). Note it in your README.
resource "azurerm_role_assignment" "github_contributor" {
  scope                = "/subscriptions/${var.subscription_id}"
  role_definition_name = "Contributor"
  principal_id         = azuread_service_principal.github.object_id
}

# Let the pipeline read/write (and lock) the state file.
resource "azurerm_role_assignment" "github_state" {
  scope                = azurerm_storage_account.tfstate.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azuread_service_principal.github.object_id
}


# ---------------------------------------------------------------------
# BLOCK 9: Outputs (you'll copy these into GitHub and the backend block)
# ---------------------------------------------------------------------
output "AZURE_CLIENT_ID" {
  description = "GitHub secret: the app's client ID"
  value       = azuread_application.github.client_id
}

output "AZURE_TENANT_ID" {
  description = "GitHub secret: your tenant ID"
  value       = data.azurerm_client_config.current.tenant_id
}

output "state_storage_account_name" {
  description = "Paste into the backend block in 02-azure/main.tf"
  value       = azurerm_storage_account.tfstate.name
}

output "github_subject_prefix" {
  description = "Double-check this matches your repo"
  value       = local.github_subject_prefix
}