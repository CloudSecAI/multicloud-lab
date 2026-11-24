# AWS Detection-as-Code: IAM Privilege Escalation (MITRE T1098)

A Terraform-built AWS security baseline and a real-time detection, deployed only through a GitHub Actions pipeline that signs in to AWS with OIDC. **No access keys are stored anywhere.**

When anyone grants IAM permissions in the account, an email alert arrives in **under a minute** with who did it, from where, and when.

## What it builds

| Layer | Resource | Why it matters |
| --- | --- | --- |
| Audit | **CloudTrail** (`lab-trail`): multi-region, log file validation on | Records every API call, with tamper-evident log files |
| Threat detection | **GuardDuty** detector | AWS-managed detection for known-bad activity |
| Data protection | Account-wide **S3 Block Public Access** | No bucket in the account can be made public |
| Log storage | Encrypted, versioned S3 bucket with a bucket policy | Only the trail can write logs to it |
| Detection | **EventBridge rule** `detect-iam-privilege-change` | Matches successful IAM permission-granting API calls (T1098) |
| Alerting | **SNS topic** `security-alerts` + email subscription | Turns each match into a readable email |

## How it works

```mermaid
flowchart LR
    A[Someone grants IAM permissions] --> B[CloudTrail records the API call]
    B --> C[EventBridge rule matches the pattern]
    C --> D[Input transformer builds a readable message]
    D --> E[SNS topic: security-alerts]
    E --> F[Email alert in under a minute]
```

```mermaid
flowchart LR
    PR[Pull request] --> P[GitHub Actions: plan]
    P --> R[Human reviews the plan]
    R --> M[Merge to main]
    M --> AP[GitHub Actions: apply]
    P -. OIDC token .-> IAM[IAM role trusts only this repo]
    AP -. OIDC token .-> IAM
```

## Repo layout

```
.github/workflows/aws-detection.yml   The pipeline: plan on PRs, apply on merge
01-aws-bootstrap/                     One-time setup, run from a laptop
    main.tf                           State bucket, GitHub OIDC provider, pipeline IAM role
01-aws-detection/                     Everything the pipeline deploys
    main.tf                           Provider, region, S3 state backend (native locking)
    baseline.tf                       CloudTrail, GuardDuty, S3 public access block (PR #1)
    detections.tf                     EventBridge rule, SNS topic, email alert (PR #2)
```

## Security design choices

- **Keyless CI/CD.** GitHub Actions exchanges a short-lived OIDC token for temporary AWS credentials. The role's trust policy accepts only this repository's pull requests and `main` branch, pinned by the repo's numeric IDs so a rename can't hijack it.
- **Keyless laptop access.** Local work uses `aws login`, which turns the console sign-in (with MFA) into short-lived, auto-rotating CLI credentials. No long-term access keys exist on the laptop.
- **Every change goes through review.** Terraform apply only runs from the pipeline after a merged pull request. Nothing is clicked together in the console.
- **Secrets stay secret.** The alert email comes from a GitHub secret and shows as `(sensitive value)` in plan output.
- **Shared, locked state.** Terraform state lives in an encrypted, versioned S3 bucket with S3-native state locking (Terraform 1.10+).
- **Auditable automation.** CloudTrail records every pipeline change under the `GitHubActions` session name, separate from human activity.

## Deploy it

**Prerequisites:** AWS CLI 2.32+ (for `aws login`), Terraform 1.10+, a GitHub repo, and an AWS account that isn't restricted by sandbox service control policies (see Lessons learned).

1. **Sign in:** `aws login --profile lab`, then `$env:AWS_PROFILE = "lab"` and confirm with `aws sts get-caller-identity`.
2. **Pre-flight:** check for leftovers that would collide with the build:
   ```powershell
   aws iam list-open-id-connect-providers
   aws guardduty list-detectors --region us-east-1
   aws cloudtrail describe-trails --region us-east-1
   ```
3. **Bootstrap (once):** in `01-aws-bootstrap`, run `terraform init`, `terraform plan` (7 to add), and `terraform apply`.
4. **GitHub secrets:** add `AWS_ROLE_ARN` (bootstrap output) and `ALERT_EMAIL`.
5. **PR #1, baseline:** put the state bucket name in `01-aws-detection/main.tf`, then open a PR with the workflow, `main.tf`, and `baseline.tf`. The plan should show **8 to add**. Merge it.
6. **PR #2, detection:** open a PR adding `detections.tf`. The plan should show **5 to add**. Merge it, then click **Confirm subscription** in the AWS email.

## Test it

```powershell
aws iam create-user --user-name detection-test-user
aws iam attach-user-policy --user-name detection-test-user --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
```

The second command is the trigger. Expected alert:

> [T1098] IAM permissions granted. Event: AttachUserPolicy | By: *(caller ARN)* | From IP: *(source IP)* | At: *(timestamp)*. Review whether this was expected.

**Result:** the event happened at 03:20:06 and the email arrived the same minute.

Clean up (detach first, because a user with an attached policy can't be deleted):

```powershell
aws iam detach-user-policy --user-name detection-test-user --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
aws iam delete-user --user-name detection-test-user
```

Detaching doesn't alert, because the rule only watches grants.

## Lessons learned

| Problem | Cause | Fix |
| --- | --- | --- |
| `InvalidClientTokenId` on every CLI call | A stale access key from an old account in `~/.aws/credentials` | Switched to `aws login` and deleted the old key |
| `AccessDeniedException ... explicit deny in a service control policy` for GuardDuty and CloudTrail | The account was created through AWS's new sign-up experience, which runs in a sandbox guarded by AWS-managed SCPs, including a deny on the IAM OIDC provider APIs | Upgraded to the Paid plan, activated advanced features, then removed **only** the SCP statement restricting us-east-1. The region floor stays, so the org is still limited to three regions |
| First PR plan said "No changes" | `baseline.tf` was committed nearly empty (pasted but not saved) | Checked line counts before committing: `(Get-Content file.tf \| Measure-Object -Line).Lines` |
| SNS subscription "missing" in the console | The console was set to us-east-2 and the topic lives in us-east-1 | Always check the region selector first |

## Azure vs. AWS

| | Azure ([02-azure](../02-azure)) | AWS (this folder) |
| --- | --- | --- |
| Audit log | Azure Activity log | CloudTrail |
| Detection engine | Sentinel scheduled analytics rule (KQL) | EventBridge event pattern |
| Timing | Runs on a schedule over a lookback window | Evaluates each event as it arrives |
| Alert | Sentinel incident | SNS email |
| Pipeline identity | Entra app registration + federated credentials | IAM role + trust policy |

**Trade-off:** EventBridge is near-instant but matches one event at a time. KQL can correlate many events, but a scheduled rule can miss logs that arrive late for its lookback window.

## What I'd improve next

- Replace `PowerUserAccess` with a custom least-privilege policy for the pipeline role.
- Use a read-only role for `plan` and a separate role for `apply`.
- Send findings to a SIEM or Security Hub, not just email.
- Add auto-remediation: a Lambda that detaches unexpected policies.

---

**Tech:** Terraform · AWS (CloudTrail, GuardDuty, EventBridge, SNS, IAM, S3, Organizations SCPs) · GitHub Actions · OIDC · MITRE ATT&CK T1098