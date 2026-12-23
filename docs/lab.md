# Lab workflow

Use an isolated, authorized AWS account. The live scripts create billable resources or change configuration. The offline test is the starting point for code review.

## Before deployment

The lab used Git Bash, AWS CLI v2, Bash, jq, curl and OpenSSH. Review [project.conf](../config/project.conf) and the [shared setup](../scripts/common.sh). Configure the named profile locally and verify its identity. The scripts expect the project name `4l1-securecloud`, region `eu-north-1` and prefix `app`. Review existing resource names, tags, SSH key locations and any shared services before proceeding. Keep the generated `.state/` directory private and available through cleanup.

## Execution order

1. [monitoring.sh](../scripts/monitoring.sh) prepares a separate log bucket and a multi-Region CloudTrail trail. Verify log delivery before provisioning the workload.
2. [deploy.sh](../scripts/deploy.sh) discovers the workstation's current IPv4 address, sets up routing and provisions Amazon Linux 2023 with Nginx. The public subnet has an internet gateway route. The private subnet retains only local routing. Verify the SSH host fingerprint independently before connecting.
3. [security.sh](../scripts/security.sh) requires the explicit `--apply` option. It attaches the instance profile and configures versioned S3 storage, the KMS key and the inline role policy. It generates deployment-specific policies. The JSON files in examples are for review only.
4. GuardDuty setup was separate. Check the approved regional detector and record its ID as a single line in `.state/detector-id` for the audit and cleanup scripts. Do not replace shared monitoring. The [case study](triage.md) uses only sample findings.
5. [audit.sh](../scripts/audit.sh) queries the live deployment. It distinguishes failed checks from query errors. [ssh-check.sh](../scripts/ssh-check.sh) can change the allowed SSH source before testing connectivity. Inspect it before use.

## Cleanup boundaries

Review `bash scripts/cleanup.sh --plan` before considering removal. The apply mode requires interactive confirmation and permanently removes the listed resources, including the root disk and test object versions. It stops on unexpected application data. Preserve any required evidence first.

Default cleanup retains the trail, log bucket, detector and key. In the original lab I separately reviewed dependencies and backed up the logs before retiring the remaining lab services. Key deletion was scheduled separately. A clean application plan alone does not verify those retained services.
