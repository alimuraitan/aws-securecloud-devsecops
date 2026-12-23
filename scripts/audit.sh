#!/usr/bin/env bash
# 4L1 SecureCloud | Read-only AWS audit. Run with bash scripts/audit.sh
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
initialize_project
export AWS_PAGER=""

read_state() {
    local file="$STATE_DIR/$1" value
    if [[ ! -s "$file" ]]; then echo "[ERROR] Missing $1" >&2; return 2; fi
    value=$(tr -d '\r\n' < "$file")
    [[ -n "$value" ]] || { echo "[ERROR] Empty $1" >&2; return 2; }
    printf '%s' "$value"
}

trail=$(read_state trail-arn)
vpc=$(read_state vpc-id)
iid=$(read_state instance-id)
sg=$(read_state sg-id)
bucket=$(read_state app-bucket)
key=$(read_state kms-key-arn)
profile=$(read_state iam-profile-id)
role=$(read_state iam-role-id)
detector=$(read_state detector-id)
if [[ "$trail" != "arn:aws:cloudtrail:$AWS_REGION:$ACCOUNT_ID:trail/$TRAIL_NAME" ||
      "$bucket" != "$PROJECT_NAME-app-$ACCOUNT_ID-$AWS_REGION" ||
      "$key" != "arn:aws:kms:$AWS_REGION:$ACCOUNT_ID:key/$(read_state kms-key-id)" ]]; then
    echo "[ERROR] State does not match account, region or project." >&2
    exit 2
fi

# A failed API request never becomes a pass or a configuration failure.
passed=0 failed=0 errors=0
audit_check() {
    local title=$1 filter=$2 rc=0
    shift 2
    local data
    if ! data=$("$@" | jq -ces 'if length==0 then error("Empty AWS response") else . end'); then
        rc=2
    else
        jq -e --arg project "$PROJECT_NAME" --arg vpc "$vpc" --arg iid "$iid" \
          --arg sg "$sg" --arg key "$key" --arg role "$role" --arg profile "$profile" \
          --arg name "$ROLE_NAME" --arg trail "$trail" "$filter" <<< "$data" >/dev/null || rc=$?
    fi
    case $rc in
        0) echo "[PASS] $title"; passed=$((passed+1)) ;;
        1) echo "[FAIL] $title"; failed=$((failed+1)) ;;
        *) echo "[ERROR] $title - check AWS or JSON errors above"; errors=$((errors+1)) ;;
    esac
}

query_aws() { aws "$@" --region "$AWS_REGION" --output json; }
instance_data() { query_aws ec2 describe-instances --instance-ids "$iid"; }
bucket_data() { query_aws s3api "$1" --bucket "$bucket" --expected-bucket-owner "$ACCOUNT_ID"; }
private_data() {
    bucket_data get-public-access-block || return 2
    bucket_data get-bucket-policy-status
}
identity_data() {
    instance_data || return 2
    query_aws iam get-instance-profile --instance-profile-name "$INSTANCE_PROFILE"
}
ssh_data() {
    instance_data || return 2
    query_aws ec2 describe-security-group-rules --filters "Name=group-id,Values=$sg"
}
trail_data() {
    query_aws cloudtrail get-trail-status --name "$trail" || return 2
    query_aws cloudtrail get-trail --name "$trail"
}

echo "===== $PROJECT_NAME | $AWS_REGION | $(date -u +%FT%TZ) ====="
audit_check "VPC exists and is available" '
    .[0].Vpcs[0] | .VpcId==$vpc and .State=="available" and
    any(.Tags[]?; .Key=="Project" and .Value==$project)' \
    query_aws ec2 describe-vpcs --vpc-ids "$vpc"

audit_check "EC2 running in project VPC" '
    .[0].Reservations[0].Instances[0] | .InstanceId==$iid and .VpcId==$vpc and
    .State.Name=="running" and any(.Tags[]?; .Key=="Project" and .Value==$project)' instance_data

audit_check "S3 private - public access blocks and bucket policy" '
    .[0].PublicAccessBlockConfiguration as $b |
    $b.BlockPublicAcls==true and $b.IgnorePublicAcls==true and
    $b.BlockPublicPolicy==true and $b.RestrictPublicBuckets==true and
    .[1].PolicyStatus.IsPublic==false' private_data

audit_check "S3 default SSE-KMS with project key" '
    .[0].ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault |
    .SSEAlgorithm=="aws:kms" and .KMSMasterKeyID==$key' bucket_data get-bucket-encryption

audit_check "KMS customer key enabled" '
    .[0].KeyMetadata | .Arn==$key and .KeyState=="Enabled" and
    .Enabled==true and .KeyManager=="CUSTOMER" and .KeyUsage=="ENCRYPT_DECRYPT"' \
    query_aws kms describe-key --key-id "$key"

audit_check "IAM project role attached to EC2" '
    .[0].Reservations[0].Instances[0].IamInstanceProfile as $ec2 |
    .[1].InstanceProfile | .InstanceProfileId==$profile and $ec2.Id==$profile and
    .Arn==$ec2.Arn and (.Roles|length)==1 and
    .Roles[0].RoleId==$role and .Roles[0].RoleName==$name' identity_data

# Conservative policy: one project SG across all interfaces and one TCP/22 IPv4 /32.
# This checks scope, not ownership of the address or current SSH connectivity.
audit_check "SSH restricted - single IPv4 /32 on TCP 22" '
    .[0].Reservations[0].Instances[0] as $i |
    ([$i.NetworkInterfaces[]?.Groups[]?.GroupId] | unique)==[$sg] and
    ( [.[1].SecurityGroupRules[] | select(.IsEgress==false and
        (.IpProtocol=="-1" or ((.IpProtocol=="tcp" or .IpProtocol=="6")
        and .FromPort<=22 and .ToPort>=22)))] |
      length==1 and .[0].GroupId==$sg and .[0].IpProtocol=="tcp" and
      .[0].FromPort==22 and .[0].ToPort==22 and
      (.[0].CidrIpv4 // "" | endswith("/32")) )' ssh_data

audit_check "CloudTrail logging - multi-region and log validation" '
    .[0].IsLogging==true and .[1].Trail.TrailARN==$trail and
    .[1].Trail.IsMultiRegionTrail==true and .[1].Trail.LogFileValidationEnabled==true' trail_data

audit_check "GuardDuty enabled" '.[0].Status=="ENABLED"' \
    query_aws guardduty get-detector --detector-id "$detector"

echo "===== PASS=$passed  FAIL=$failed  ERROR=$errors ====="
if (( errors )); then exit 2; fi
if (( failed )); then exit 1; fi
exit 0
