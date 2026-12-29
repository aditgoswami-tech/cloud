# Manual Intervention Guidelines (Fallback Procedures)

Use these procedures when automated remediation fails (e.g., Lambda throttling, IAM failure, cross-account policy, or active attacker persistence).

## Scenario A: S3 Bucket Remains Public
```bash
# 1. Inspect current state
aws s3api get-public-access-block --bucket <BUCKET_NAME>
aws s3api get-bucket-policy --bucket <BUCKET_NAME>

# 2. Force-enable all Block Public Access settings
aws s3api put-public-access-block \
  --bucket <BUCKET_NAME> \
  --public-access-block-configuration \
    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

# 3. Delete malicious/overly permissive policy and reset ACL
aws s3api delete-bucket-policy --bucket <BUCKET_NAME>
aws s3api put-bucket-acl --bucket <BUCKET_NAME> --acl private
```

## Scenario B: Overly Permissive Security Group Still Open
```bash
# 1. Inspect ingress rules
aws ec2 describe-security-groups --group-ids <SG_ID> \
  --query "SecurityGroups[0].IpPermissions"

# 2. Revoke offending rule
aws ec2 revoke-security-group-ingress \
  --group-id <SG_ID> \
  --protocol tcp --port 22 --cidr 0.0.0.0/0
```
If an attacker is actively connected, move the EC2 instance to a quarantine Security Group (no inbound/outbound rules) and snapshot EBS volumes for forensics.

## Scenario C: Compromised IAM Credentials
```bash
aws iam update-access-key \
  --user-name <IAM_USER> \
  --access-key-id <ACCESS_KEY_ID> \
  --status Inactive
```
Attach an explicit `DenyAll` inline policy to revoke active sessions while investigating CloudTrail logs.
