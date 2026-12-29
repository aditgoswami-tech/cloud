import json
import os
import boto3

sns = boto3.client("sns")


def lambda_handler(event, context):
    detail = event.get("detail", {})
    event_name = detail.get("eventName", "UnknownEvent")
    actor = detail.get("userIdentity", {}).get("arn", "UnknownActor")
    src_ip = detail.get("sourceIPAddress", "UnknownIP")
    region = event.get("region", "UnknownRegion")

    msg = {
        "alert": "Suspicious AWS API Call Detected",
        "eventName": event_name,
        "actor": actor,
        "sourceIP": src_ip,
        "region": region,
        "requestParameters": detail.get("requestParameters", {}),
    }

    sns.publish(
        TopicArn=os.environ["SNS_TOPIC_ARN"],
        Subject=f"[SECURITY ALERT] {event_name} in {region}",
        Message=json.dumps(msg, indent=2),
    )
    return {"statusCode": 200, "body": "Alert sent"}
