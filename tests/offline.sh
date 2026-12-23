#!/usr/bin/env bash
# Check repository examples without credentials or calls to AWS.
set -euo pipefail
cd "$(dirname "$0")/.."
for script in scripts/*.sh config/project.conf tests/*.sh; do bash -n "$script"; done
echo "PASS  Bash syntax"
for policy in iam/*.json examples/*policy.json; do
  jq -e '.Version == "2012-10-17" and (.Statement | length > 0)' "$policy" >/dev/null
done
jq -e '.Statement | length==1 and .[0].Principal.Service=="ec2.amazonaws.com" and .[0].Action=="sts:AssumeRole"' iam/trust-policy.json >/dev/null
jq -e '([.Statement[] | select(.Effect=="Allow") | .Action | if type=="array" then .[] else . end] | sort) ==
(["s3:GetObject","s3:PutObject","s3:ListBucket","kms:Decrypt","kms:GenerateDataKey"] | sort)
and any(.Statement[]; .Sid=="ReadWriteApplicationObjects" and (.Resource|endswith("/app/*")))' examples/ec2-s3-policy.json >/dev/null
echo "PASS  Example policy structure, EC2 trust and expected role actions"
jq -e 'length==13 and (map(.Event)|unique|length)==10 and
  all(.[]; keys==["Event","Region","Time"]) and
  (map(select(.Event=="CreateSampleFindings"))|length)==2' examples/management-events.json >/dev/null
echo "PASS  13 selected events, 10 types, 2 sample requests"
test "$(grep -c '^\[PASS\]' examples/audit.txt)" -eq 9
grep -Fq 'PASS=9  FAIL=0  ERROR=0' examples/audit.txt
echo "PASS  Recorded audit summary matches its nine rows"
