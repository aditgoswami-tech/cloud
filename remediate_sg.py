import json
import os
import boto3

ec2 = boto3.client("ec2")
sns = boto3.client("sns")
SENSITIVE_PORTS = {22, 3389}


def lambda_handler(event, context):
    sg_id = event.get("detail", {}).get("requestParameters", {}).get("groupId")
    if not sg_id:
        return {"statusCode": 400, "body": "No groupId in event"}

    resp = ec2.describe_security_groups(GroupIds=[sg_id])
    revoked = []

    for perm in resp["SecurityGroups"][0].get("IpPermissions", []):
        from_port = perm.get("FromPort")
        to_port = perm.get("ToPort")
        if (
            from_port in SENSITIVE_PORTS
            or to_port in SENSITIVE_PORTS
            or perm.get("IpProtocol") == "-1"
        ):
            open_v4 = [
                r for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"
            ]
            if open_v4:
                to_revoke = {
                    "IpProtocol": perm["IpProtocol"],
                    "FromPort": from_port,
                    "ToPort": to_port,
                    "IpRanges": open_v4,
                }
                ec2.revoke_security_group_ingress(
                    GroupId=sg_id, IpPermissions=[to_revoke]
                )
                revoked.append(to_revoke)

    if revoked:
        sns.publish(
            TopicArn=os.environ["SNS_TOPIC_ARN"],
            Subject=f"[AUTO-REMEDIATED] Revoked 0.0.0.0/0 on {sg_id}",
            Message=json.dumps(
                {"securityGroupId": sg_id, "revokedRules": revoked}, indent=2
            ),
        )

    return {"statusCode": 200, "revoked": revoked}
