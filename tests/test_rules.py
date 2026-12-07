import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from rules import check_policy, max_severity  # noqa: E402


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


class RuleTests(unittest.TestCase):
    def test_full_admin_is_high(self):
        f = check_policy(policy({"Effect": "Allow", "Action": "*", "Resource": "*"}))
        self.assertEqual(max_severity(f), "HIGH")
        self.assertIn("FULL_ADMIN", {x["rule"] for x in f})

    def test_scoped_read_is_low(self):
        f = check_policy(policy({"Effect": "Allow", "Action": ["s3:GetObject"],
                                 "Resource": "arn:aws:s3:::my-bucket/*"}))
        self.assertEqual(f, [])
        self.assertEqual(max_severity(f), "LOW")

    def test_service_wildcard_is_medium(self):
        f = check_policy(policy({"Effect": "Allow", "Action": "s3:*",
                                 "Resource": "arn:aws:s3:::my-bucket"}))
        self.assertEqual(max_severity(f), "MEDIUM")

    def test_passrole_is_escalation(self):
        f = check_policy(policy({"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}))
        self.assertIn("PRIVILEGE_ESCALATION", {x["rule"] for x in f})
        self.assertEqual(max_severity(f), "HIGH")

    def test_wildcard_resource_with_condition_is_ok(self):
        f = check_policy(policy({"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*",
                                 "Condition": {"StringEquals": {"aws:RequestedRegion": "eu-central-1"}}}))
        self.assertEqual(f, [])

    def test_deny_is_ignored(self):
        f = check_policy(policy({"Effect": "Deny", "Action": "*", "Resource": "*"}))
        self.assertEqual(f, [])

    def test_single_statement_dict(self):
        f = check_policy({"Statement": {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}})
        self.assertIn("NOT_ACTION", {x["rule"] for x in f})


if __name__ == "__main__":
    unittest.main()
