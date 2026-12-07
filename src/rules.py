"""Deterministic IAM policy checks.

These run before the LLM so obvious risks are always caught,
even if Bedrock is unavailable or its answer is wrong.
"""

# Actions that allow privilege escalation when granted broadly.
ESCALATION_ACTIONS = {
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:createaccesskey",
    "iam:updateassumerolepolicy",
    "sts:assumerole",
}

SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def check_policy(policy: dict) -> list[dict]:
    """Return a list of findings: {"severity", "rule", "detail"}."""
    findings = []
    for i, stmt in enumerate(_as_list(policy.get("Statement"))):
        if stmt.get("Effect") != "Allow":
            continue
        actions = [a.lower() for a in _as_list(stmt.get("Action"))]
        resources = _as_list(stmt.get("Resource"))
        has_condition = bool(stmt.get("Condition"))
        where = f"Statement[{i}]"

        if "*" in actions:
            findings.append({"severity": "HIGH", "rule": "FULL_ADMIN",
                             "detail": f'{where} allows "Action": "*".'})
        for a in actions:
            if a.endswith(":*") and a != "*":
                findings.append({"severity": "MEDIUM", "rule": "SERVICE_WILDCARD",
                                 "detail": f'{where} allows every action of a service ("{a}").'})
        if "NotAction" in stmt:
            findings.append({"severity": "MEDIUM", "rule": "NOT_ACTION",
                             "detail": f"{where} uses NotAction with Allow, which grants everything else."})
        if "*" in resources and not has_condition:
            findings.append({"severity": "MEDIUM", "rule": "WILDCARD_RESOURCE",
                             "detail": f'{where} uses "Resource": "*" without a Condition.'})
        for a in actions:
            if a in ESCALATION_ACTIONS or (a == "iam:*"):
                findings.append({"severity": "HIGH", "rule": "PRIVILEGE_ESCALATION",
                                 "detail": f'{where} grants "{a}", which can lead to privilege escalation.'})
    return findings


def max_severity(findings: list[dict]) -> str:
    if not findings:
        return "LOW"
    return max((f["severity"] for f in findings), key=SEVERITY_ORDER.__getitem__)
