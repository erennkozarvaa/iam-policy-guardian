# IAM Policy Guardian

Serverless tool that watches IAM policy changes in an AWS account and reviews them for
least-privilege violations, using **deterministic rules + Amazon Bedrock**.

When someone attaches or edits an IAM policy, the tool:
1. Runs rule-based checks (`"Action": "*"`, `"Resource": "*"`, privilege-escalation actions like `iam:PassRole`, ...).
2. Asks a Bedrock model to explain the risk and suggest a tighter policy.
3. Stores the finding in DynamoDB and e-mails an alert (SNS) if the risk is high.

> **Status:** implemented and CI-validated (unit tests + `terraform validate`), not yet deployed to a live AWS account.
> The example alert below is illustrative.

## Architecture

```
CloudTrail ──► EventBridge rule ──► Lambda ──► Bedrock (Converse API)
 (PutUserPolicy, AttachRolePolicy,    │
  CreatePolicy, ...)                  ├──► DynamoDB  (finding history)
                                      └──► SNS       (e-mail alert)
```

## Design decisions

- **Rules first, LLM second.** Obvious risks are caught by code, so detection does not depend on the model.
  The final risk is `max(rule risk, AI risk)`, so the LLM can never downgrade a rule finding.
- **Graceful degradation.** If Bedrock fails or times out, the alert is still sent with rule findings only.
- **Converse API instead of a Bedrock Agent.** One well-defined task does not need agent orchestration;
  a single call is cheaper, faster and easier to debug.
- **Least-privilege Lambda role.** The function can only read IAM policies, invoke Bedrock models,
  write to its own table and publish to its own topic.
- **Cost control.** Bedrock is invoked only on IAM policy changes, which are rare events.

## Example alert

```
Subject: [IAM HIGH] AttachUserPolicy:test-user

Risk: HIGH
Summary: The policy grants full administrative access ...
Rule findings:
- [HIGH] Statement[0] allows "Action": "*".
Suggested policy: { ... }
```

## Deploy

Prerequisites:
- Terraform >= 1.6 and AWS credentials
- A CloudTrail trail recording management events (the first trail's management events are free)
- Model access enabled in the Bedrock console for the model in `model_id`

```bash
cd terraform
terraform init
terraform apply -var="alert_email=you@example.com"
```

Confirm the SNS subscription e-mail, then test with an intentionally risky policy:

```bash
aws iam create-user --user-name guardian-test
aws iam attach-user-policy --user-name guardian-test \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

Clean up:

```bash
aws iam detach-user-policy --user-name guardian-test \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-user --user-name guardian-test
terraform destroy
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Roadmap

- [ ] Deploy from GitHub Actions with OIDC (no long-lived keys)
- [ ] Bedrock tool use: let the model fetch CloudTrail history of the affected principal
- [ ] Simple dashboard for the findings table
