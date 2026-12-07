"""Lambda entry point: analyse IAM policy changes coming from CloudTrail via EventBridge."""

import json
import logging
import os
import time
import uuid
from urllib.parse import unquote

import boto3

from rules import SEVERITY_ORDER, check_policy, max_severity

log = logging.getLogger()
log.setLevel(logging.INFO)

MODEL_ID = os.environ.get("MODEL_ID", "")
TABLE_NAME = os.environ.get("TABLE_NAME", "")
TOPIC_ARN = os.environ.get("TOPIC_ARN", "")
ALERT_MIN_SEVERITY = os.environ.get("ALERT_MIN_SEVERITY", "HIGH")

iam = boto3.client("iam")
bedrock = boto3.client("bedrock-runtime", region_name=os.environ.get("BEDROCK_REGION"))
dynamodb = boto3.resource("dynamodb")
sns = boto3.client("sns")

SYSTEM_PROMPT = (
    "You are an AWS IAM security reviewer. Evaluate the given IAM policy against "
    "least-privilege. Respond ONLY with JSON of the form: "
    '{"risk": "LOW|MEDIUM|HIGH", "summary": "<2-3 sentences>", '
    '"findings": ["..."], "suggested_policy": {<a tighter IAM policy>}}. '
    "Use placeholders like <BUCKET_NAME> when you cannot know a real ARN."
)


def extract_policy(detail: dict) -> tuple[str, dict | None]:
    """Return (target description, policy document) from a CloudTrail event detail."""
    name = detail.get("eventName", "")
    params = detail.get("requestParameters") or {}
    target = (params.get("userName") or params.get("roleName")
              or params.get("groupName") or params.get("policyName")
              or params.get("policyArn") or "unknown")

    # Inline policies / CreatePolicy / CreatePolicyVersion carry the document directly.
    doc = params.get("policyDocument")
    if doc:
        return f"{name}:{target}", json.loads(unquote(doc))

    # Attach* calls only carry an ARN, so fetch the default version.
    arn = params.get("policyArn")
    if arn:
        version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
        raw = iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"]
        return f"{name}:{target}", raw if isinstance(raw, dict) else json.loads(unquote(raw))

    return f"{name}:{target}", None


def ask_bedrock(policy: dict, rule_findings: list[dict]) -> dict:
    prompt = (
        "IAM policy:\n" + json.dumps(policy, indent=2)
        + "\n\nAutomated rule checks already found:\n" + json.dumps(rule_findings, indent=2)
    )
    resp = bedrock.converse(
        modelId=MODEL_ID,
        system=[{"text": SYSTEM_PROMPT}],
        messages=[{"role": "user", "content": [{"text": prompt}]}],
        inferenceConfig={"maxTokens": 1000, "temperature": 0},
    )
    text = resp["output"]["message"]["content"][0]["text"]
    start, end = text.find("{"), text.rfind("}")
    return json.loads(text[start:end + 1])


def lambda_handler(event, context):
    detail = event.get("detail", {})
    target, policy = extract_policy(detail)
    if policy is None:
        log.info("No policy document for %s, skipping", target)
        return {"status": "skipped"}

    rule_findings = check_policy(policy)
    rule_risk = max_severity(rule_findings)

    # The LLM explains and suggests fixes; if it fails we still alert on rule results.
    try:
        ai = ask_bedrock(policy, rule_findings)
    except Exception as exc:  # noqa: BLE001
        log.warning("Bedrock analysis failed: %s", exc)
        ai = {"risk": rule_risk, "summary": "AI analysis unavailable.", "findings": [], "suggested_policy": None}

    # Never let the LLM lower a risk that the rules detected.
    ai_risk = ai.get("risk") if ai.get("risk") in SEVERITY_ORDER else "LOW"
    final_risk = max(rule_risk, ai_risk, key=SEVERITY_ORDER.__getitem__)

    record = {
        "id": str(uuid.uuid4()),
        "timestamp": int(time.time()),
        "target": target,
        "actor": detail.get("userIdentity", {}).get("arn", "unknown"),
        "risk": final_risk,
        "rule_findings": json.dumps(rule_findings),
        "ai_summary": ai.get("summary", ""),
        "ai_findings": json.dumps(ai.get("findings", [])),
        "suggested_policy": json.dumps(ai.get("suggested_policy")),
        "policy": json.dumps(policy),
    }
    dynamodb.Table(TABLE_NAME).put_item(Item=record)

    if SEVERITY_ORDER[final_risk] >= SEVERITY_ORDER[ALERT_MIN_SEVERITY]:
        lines = [
            f"Risk: {final_risk}",
            f"Change: {target}",
            f"By: {record['actor']}",
            "",
            "Summary:", ai.get("summary", ""),
            "",
            "Rule findings:", *[f"- [{f['severity']}] {f['detail']}" for f in rule_findings],
            "",
            "Suggested policy:", json.dumps(ai.get("suggested_policy"), indent=2),
        ]
        sns.publish(TopicArn=TOPIC_ARN, Subject=f"[IAM {final_risk}] {target}"[:100], Message="\n".join(lines))

    log.info("Analysed %s -> %s", target, final_risk)
    return {"status": "analysed", "risk": final_risk}
