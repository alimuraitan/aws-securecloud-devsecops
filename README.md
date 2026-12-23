# SecureCloud | AWS security lab

Can a web server accept public traffic while keeping its storage private? I built a small AWS environment in Stockholm, then tested what a visitor, an administrator and the application role could actually do.

**One test caught the distinction.** From the EC2 role, I uploaded a file, downloaded it and verified its SHA-256 digest. When I tried to delete that same file, S3 returned `AccessDenied`. The [role policy](examples/ec2-s3-policy.json) shows exactly which actions the application received.

[Architecture](docs/architecture.png) · [Audit results](examples/audit.txt) · [GuardDuty investigation](docs/triage.md) · [Lab workflow](docs/lab.md)

![Web traffic through an internet gateway to EC2, private S3 storage with KMS, and separate monitoring services](docs/architecture.png)

## What I verified

| Question | Observed in the lab | Implementation or evidence |
|---|---|---|
| Could an outside client reach the site? | Nginx returned HTTP 200. SSH from CloudShell timed out while the approved workstation connected. I checked the inbound /32 rule alongside those results. | [Network and host](scripts/deploy.sh) |
| Did repeating deployment duplicate the network? | The VPC and both subnet IDs stayed the same across two runs. | [Resource discovery](scripts/deploy.sh) |
| What could the instance role access? | Read and upload under `app/` succeeded. Deletion, listing outside the prefix and anonymous retrieval were denied. | [EC2 trust](iam/trust-policy.json) · [Bucket policy](examples/bucket-policy.json) |
| Was the intended key used? | Object metadata reported SSE-KMS and the project key. | [Key policy](examples/key-policy.json) |
| What changed in the account? | 13 selected CloudTrail management events covered 10 event types, including two changes to SSH rules. | [Sanitized timeline](examples/management-events.json) |
| Did the configuration checks pass? | Nine passed in the recorded run, with zero failures and zero query errors. | [Audit script](scripts/audit.sh) · [Recorded output](examples/audit.txt) |

## Investigating an alert

GuardDuty displayed a high-severity Bitcoin-related DNS finding. Before escalating, I checked the sample flag and correlated two `CreateSampleFindings` requests 50 seconds apart. All three alerts were training samples. I documented what would justify containment in a real case in the [triage report](docs/triage.md).

## Review locally

With Bash and jq installed, run from the repository root:

```bash
bash tests/offline.sh
```

This checks Bash syntax, example policy structure, the event timeline and the recorded audit summary. It makes no AWS requests. Open [the static page](web/index.html) locally to inspect the site.

## Limits and cleanup

The original deployment was a short-lived lab. It used HTTP for a demonstration page and a single EC2 instance. The samples exercised investigation, not detection performance. After preserving the evidence, I removed the workload and monitoring resources. The final check recorded the customer-managed key in `PendingDeletion`.

The public examples use placeholder account and key identifiers. Raw logs, deployment state, private keys, screenshots and the original Git history stay outside this repository. Review the [workflow and cleanup boundaries](docs/lab.md) before any live use.

**Ali Saleh Bin Muraitan** · Cloud security and incident investigation
