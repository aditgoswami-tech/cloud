import json
import os
import boto3

s3 = boto3.client("s3")
sns = boto3.client("sns")


def lambda_handler(event, context):
    detail = event.get("detail", {})
    bucket = detail.get("requestParameters", {}).get("bucketName")
    if not bucket:
        return {"statusCode": 400, "body": "No bucketName in event"}

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    sns.publish(
        TopicArn=os.environ["SNS_TOPIC_ARN"],
        Subject=f"[AUTO-REMEDIATED] S3 Public Access Blocked: {bucket}",
        Message=json.dumps(
            {
                "bucket": bucket,
                "action": "Enabled all Block Public Access settings",
            },
            indent=2,
        ),
    )
    return {"statusCode": 200, "body": f"Remediated {bucket}"}
