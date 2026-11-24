# Multicloud Detection-as-Code Lab

The same threat detection, **MITRE ATT&CK T1098 (Account Manipulation)**, built across clouds with Terraform and shipped only through GitHub Actions pipelines that sign in with OIDC. No cloud credentials are stored in this repo or in GitHub.

| Project | Cloud | Detection engine | Alert | Status |
| --- | --- | --- | --- | --- |
| [Sentinel Detection-as-Code](02-azure/README.md) | Azure | Sentinel scheduled KQL rule | Sentinel incident | ✅ Complete |
| [AWS Detection-as-Code](01-aws-detection/README.md) | AWS | EventBridge event pattern on CloudTrail | SNS email | ✅ Complete |
| GCP Detection-as-Code | Google Cloud | Cloud Logging log-based alert | Cloud Monitoring email | 🚧 Next |

## The pattern every project follows

1. **Bootstrap once** from a laptop: remote state storage plus an OIDC trust that only this repo can use.
2. **Every change is a pull request.** GitHub Actions runs `terraform plan` so the change can be reviewed.
3. **Merge to deploy.** The pipeline runs `terraform apply`. Nothing is built by hand in a console.
4. **Prove it works.** Make a harmless permission grant on purpose and watch the detection catch it.

## Repo layout

```
.github/workflows/      One pipeline per cloud
01-aws-bootstrap/       AWS one-time setup
01-aws-detection/       AWS baseline + detection
02-azure-bootstrap/     Azure one-time setup
02-azure/               Sentinel workspace + detection
```

**Tech:** Terraform · GitHub Actions · OIDC workload identity federation · Microsoft Sentinel · KQL · AWS CloudTrail, GuardDuty, EventBridge, SNS · MITRE ATT&CK