# IAM Compliance Automation (ETV)

Automated IAM compliance enforcement built on top of the existing ETV non-compliance
report. Adds stateful escalation (warn → follow-up → disable/rotate keys) via Jenkins,
S3 state tracking, and SES notifications.

## What It Does

Runs daily via Jenkins and checks every IAM user for:

| Check | Threshold | Source |
|-------|-----------|--------|
| User last login | 75 days | Existing ETV script |
| Password last changed | 75 days | Existing ETV script |
| Access key 1 last rotated | 75 days | Existing ETV script |
| Access key 2 last used | 15 days | Existing ETV script |
| MFA not enabled (console users) | — | Existing ETV script |
| Inline policies attached | — | Existing ETV script |

### Escalation Timeline (NEW)

```
Day 0   → Violation detected → Individual warning email to user
        → Summary HTML report to admin team (same format as existing script)

Day 7   → Still non-compliant → Urgent follow-up email to user

Day 14  → Still non-compliant → Access keys DISABLED
        → New keys auto-created and emailed to user
        → Old keys deleted
```

### Two Email Streams

1. **Summary report** → sent to admin team addresses (same as your existing script)
2. **Individual emails** → sent to each non-compliant user via IAM `Email` tag (NEW)

## Project Structure

```
iam-compliance/
├── config.yaml              # All settings (thresholds, AWS, escalation, feature flags)
├── Jenkinsfile              # Scripted pipeline (daily cron at 08:00 UTC)
├── requirements.txt         # Python dependencies (boto3, pyyaml)
├── iam-policy.json          # Least-privilege IAM policy for Jenkins role
├── src/
│   ├── iam_compliance.py    # Main compliance engine
│   └── tag_users.py         # Utility to add Email tags to IAM users
└── templates/
    ├── __init__.py
    └── email_templates.py   # HTML + plain text templates (4 types)
```

## Setup

### 1. Tag IAM Users with Email Addresses

IAM users don't have emails natively. We store them as IAM user tags:

```bash
# See who's already tagged
python src/tag_users.py --config config.yaml --list

# Interactive mode (prompts for each untagged user)
python src/tag_users.py --config config.yaml

# Bulk mode from CSV (format: username,email per line, no header)
python src/tag_users.py --config config.yaml --csv users.csv
```

Users without an `Email` tag will still appear in the admin summary report
but won't receive individual compliance emails.

### 2. Create the S3 Bucket for State

```bash
aws s3 mb s3://your-iam-compliance-state-bucket --region af-south-1

aws s3api put-bucket-versioning \
    --bucket your-iam-compliance-state-bucket \
    --versioning-configuration Status=Enabled

aws s3api put-bucket-encryption \
    --bucket your-iam-compliance-state-bucket \
    --server-side-encryption-configuration \
    '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
```

### 3. Create the IAM Policy

Edit `iam-policy.json` — replace the bucket name and account ID ARN,
then attach to the Jenkins node's IAM role:

```bash
aws iam create-policy \
    --policy-name IAMComplianceAutomation \
    --policy-document file://iam-policy.json
```

### 4. Edit config.yaml

Required changes:
- `s3.bucket` → your actual bucket name
- `excluded_users` → add service accounts to skip

Optional tuning:
- `escalation.followup_after_days` (default: 7)
- `escalation.disable_after_days` (default: 14)
- `features.*` → toggle individual emails, summary report, MFA check, etc.

### 5. Jenkins Setup

1. Create a Pipeline job
2. Point SCM to this repo
3. Script path: `Jenkinsfile`
4. Built-in cron: `0 8 * * *` (daily at 08:00 UTC)
5. Jenkins node needs Python 3.9+ and AWS credentials

### 6. Test with Dry Run

```bash
# Locally
python src/iam_compliance.py --config config.yaml --dry-run

# Via Jenkins — check the DRY_RUN parameter when building
```

Dry run evaluates all users and logs what *would* happen but sends no emails,
changes no keys, and doesn't write state to S3.

## How State Works

State is a JSON file in S3 (`s3://bucket/iam-compliance/state.json`) that
tracks per-user violation history:

```json
{
  "last_run": "2026-03-25T08:00:00+00:00",
  "users": {
    "john.doe": {
      "email": "john@company.com",
      "violations": {
        "access_key_rotation": {
          "first_notified": "2026-03-11T08:00:00+00:00",
          "followup_notified": "2026-03-18T08:00:00+00:00",
          "status": "warned",
          "key_id": "AKIAXXXXXXXX"
        }
      }
    }
  }
}
```

This gives the automation memory between daily Jenkins runs. Status progression:
`notified` → `warned` → `disabled` / `escalated`.

## Differences from the Existing Script

| Aspect | Existing Script | This Automation |
|--------|----------------|-----------------|
| Credential report | `subprocess` + `aws cli` | `boto3` API (no cli dependency) |
| Email target | Team addresses only | Team summary + individual user emails |
| Action on violation | Report only | Report → warn → follow-up → disable/rotate |
| State | Stateless (runs fresh each time) | S3 state file tracks escalation history |
| Thresholds | Hardcoded | Configurable via `config.yaml` |
| MFA + inline policy check | Yes | Yes (preserved, toggleable via feature flags) |

## Security Notes

- Access keys are emailed via SES in plain text. For higher security, consider
  presigned S3 URLs or AWS Secrets Manager delivery.
- S3 state is encrypted at rest (AES-256) and versioned.
- The Jenkins IAM role follows least-privilege — see `iam-policy.json`.
