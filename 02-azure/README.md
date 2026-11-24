# Azure Sentinel Detection-as-Code: Role Assignment Monitoring (MITRE T1098)

A Microsoft Sentinel workspace and analytics rule, built entirely with Terraform and deployed only through a GitHub Actions pipeline that signs in to Azure with OIDC. **No client secrets are stored anywhere.**

When anyone creates a new Azure role assignment, Sentinel raises an incident with the caller and source IP as clickable entities.

## What it builds

| Layer | Resource | Why it matters |
| --- | --- | --- |
| Workspace | Resource group `rg-sentinel-lab` + Log Analytics workspace `law-sentinel-lab` | Where security logs are stored and queried |
| SIEM | Microsoft Sentinel enabled on the workspace | Analytics rules, incidents, MITRE coverage |
| Data | Diagnostic setting `activity-log-to-sentinel` | Streams the subscription's Activity log into the `AzureActivity` table |
| Detection | Scheduled analytics rule **"New Azure role assignment created"** | Flags successful role assignment writes (T1098), severity Medium |

## How it works

```mermaid
flowchart LR
    A[Someone creates a role assignment] --> B[Azure Activity log]
    B --> C[Diagnostic setting]
    C --> D[AzureActivity table in Sentinel]
    D --> E[Scheduled KQL rule runs hourly]
    E --> F[Sentinel incident with Account + IP entities]
```

```mermaid
flowchart LR
    PR[Pull request] --> P[GitHub Actions: plan]
    P --> R[Human reviews the plan]
    R --> M[Merge to main]
    M --> AP[GitHub Actions: apply]
    P -. OIDC token .-> ID[Entra app: federated credentials trust only this repo]
    AP -. OIDC token .-> ID
```

## Repo layout

```
.github/workflows/azure-sentinel.yml   The pipeline: plan on PRs, apply on merge
02-azure-bootstrap/                    One-time setup, run from a laptop
    main.tf                            State storage, app registration, federated credentials
02-azure/                              Everything the pipeline deploys
    main.tf                            Provider, remote state, workspace, Sentinel
    data-connector.tf                  Activity log into Sentinel
    detections.tf                      The T1098 analytics rule
```

## The detection

| Setting | Value |
| --- | --- |
| Data source | `AzureActivity` |
| Logic | Successful role assignment write operations |
| Frequency / lookback | Every hour, over the last hour |
| Severity | Medium |
| MITRE ATT&CK | Persistence, Privilege Escalation · T1098 Account Manipulation |
| Entities | Account (caller) and IP (caller IP address) |

The full KQL query lives in `detections.tf`.

## Security design choices

- **Keyless CI/CD.** GitHub Actions trades a short-lived OIDC token for an Entra ID access token. Federated credentials only trust this repo's pull requests and `main` branch.
- **IDs aren't hardcoded.** The subscription ID comes from a variable and GitHub secrets (`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`), so the code is safe to publish.
- **Remote, shared state.** Terraform state lives in Azure Storage, not on a laptop.
- **No portal drift.** The rule is managed only by Terraform. Changes go through a pull request, never the portal's rule editor.

## Deploy it

1. **Sign in:** `az login`, then set `$env:TF_VAR_subscription_id = (az account show --query id -o tsv)`.
2. **Bootstrap (once):** in `02-azure-bootstrap`, run `terraform init`, `plan`, and `apply`. This creates the state storage and the app registration the pipeline uses.
3. **GitHub secrets:** add `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, and `AZURE_SUBSCRIPTION_ID`.
4. **First build + state migration:** the workspace and Sentinel were first applied from the laptop, then the state was moved into the remote backend with `terraform init -migrate-state`.
5. **PR #1:** add the workflow. Its plan shows **No changes**, which proves the pipeline can log in and read the shared state.
6. **PR #2:** add `data-connector.tf`. The plan should show **1 to add**. Merge, then wait 15–30 minutes for `AzureActivity` data to appear.
7. **PR #3:** add `detections.tf`. Merge, and the rule appears under Sentinel **Analytics → Active rules**.

**Why separate PRs for data and detection?** Sentinel won't save a rule that queries a table that doesn't exist yet. `AzureActivity` only appears once logs are flowing.

## Test it

```powershell
$me = az ad signed-in-user show --query id -o tsv
$rg = az group show -n rg-sentinel-lab --query id -o tsv
az role assignment create --assignee-object-id $me --assignee-principal-type User --role Reader --scope $rg
```

Within the next scheduled run, an incident appears in Sentinel with your account and IP as entities. Clean up:

```powershell
az role assignment delete --assignee $me --role Reader --scope $rg
```

## Lessons learned

| Problem | Cause | Fix |
| --- | --- | --- |
| Provider version conflict on `init` | An old `.terraform.lock.hcl` pinned a different azurerm major version | `terraform init -upgrade` |
| Pasted subscription ID was rejected | The variable is `sensitive`, so the prompt hides input, and it got pasted several times | Set it from the CLI with `TF_VAR_subscription_id` instead of typing it |
| Rule creation failed | The `AzureActivity` table didn't exist yet | Ship the data connector first, then the rule |
| Test event fell outside the window | Scheduled rules only see events that arrived within their lookback | Create a fresh test event right before the rule's next run |

## What I'd improve next

- Replace the broad pipeline role with a custom least-privilege role.
- Split a read-only identity for `plan` from the one that runs `apply`.
- Add a test step that fires the detection automatically after each deploy.
- Pull the AWS and GCP alerts into Sentinel for one pane of glass.

---

**Tech:** Terraform · Microsoft Sentinel · Log Analytics · KQL · Entra ID · GitHub Actions · OIDC · MITRE ATT&CK T1098