# Cloud Security Incident Response Runbook: S3 Public Exposure & Open Security Groups

**Severity:** P1 — Critical (confirmed data exposure) / P2 — High (misconfiguration without exfiltration)  
**Framework:** NIST SP 800-61 Incident Response Lifecycle  
**SLA:** Acknowledge in <= 15 min | Contain in <= 30 min

## 1. Detection
- **EventBridge Rules** match CloudTrail management events:
  - `PutBucketPolicy`, `PutBucketAcl`, `PutBucketPublicAccessBlock` (S3)
  - `AuthorizeSecurityGroupIngress` (EC2)
- **Alerting Lambda (`lambdas/alert_handler.py`)** enriches events (actor ARN, source IP, region, parameters) and publishes alerts to the **SNS Topic (`SecurityAlertsTopic`)**.
- **Supporting Signals:** Amazon GuardDuty findings (`Policy:S3/BucketAnonymousAccessGranted`), AWS Config rules (`s3-bucket-public-read-prohibited`, `restricted-ssh`).

## 2. Analysis & Triage
1. Verify the alert in CloudTrail Event History using `eventID` or `requestID`.
2. Identify the actor: inspect `userIdentity.arn`, `userIdentity.type`, and `sourceIPAddress`.
3. Assess blast radius:
   - Check S3 Server Access Logs / CloudTrail Data Events (`GetObject`, `ListObjectsV2`) for external reads.
   - Check whether the affected Security Group is attached to any EC2 instance with a public IP.

## 3. Containment
- **Automated Playbook 1 (`lambdas/remediate_s3.py`):** Enables all four S3 Block Public Access settings on the affected bucket.
- **Automated Playbook 2 (`lambdas/remediate_sg.py`):** Revokes any `0.0.0.0/0` ingress rule on ports `22` (SSH), `3389` (RDP), or `-1` (all traffic).
- **Manual Fallback:** See `docs/MANUAL_INTERVENTION.md`.

## 4. Eradication
1. Remove unauthorized bucket policies, ACL grants, or rogue IAM users/roles.
2. Check for persistence mechanisms (disabled CloudTrail logging, new IAM policies, unauthorized Lambda functions).
3. Confirm in CloudTrail that no unauthorized API calls occurred post-containment.

## 5. Recovery & Post-Incident
1. Restore least-privilege policies from version-controlled IaC.
2. Verify legitimate application access returns HTTP `200`.
3. Hold a blameless post-incident review within 48 hours documenting root cause, MTTD, MTTR, and preventive SCPs.
