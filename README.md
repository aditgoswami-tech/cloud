# Cloud Security Incident Response Runbook with Automated Alerting

AWS CloudFormation stack and NIST-aligned Incident Response Runbook demonstrating automated detection, alerting, and remediation for S3 public exposure and overly permissive EC2 Security Groups.

## Structure
- `template.yaml` — CloudFormation template (vulnerable resources, SNS topic, EventBridge rules, IAM roles, 3 Lambda functions)
- `lambdas/` — Standalone Python source for `alert_handler.py`, `remediate_s3.py`, and `remediate_sg.py`
- `docs/RUNBOOK.md` — Full NIST SP 800-61 incident response runbook
- `docs/MANUAL_INTERVENTION.md` — Step-by-step CLI fallback procedures

## Deploy
```bash
aws cloudformation deploy \
  --template-file template.yaml \
  --stack-name ir-runbook-stack \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides AlertEmail=your-email@example.com
```
Confirm the SNS email subscription sent to your inbox. Note that AWS CloudTrail must have a trail enabled in your region to deliver management events to EventBridge.

## Clean Up
```bash
aws cloudformation delete-stack --stack-name ir-runbook-stack
```
