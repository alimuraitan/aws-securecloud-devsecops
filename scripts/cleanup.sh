#!/usr/bin/env bash
# 4L1 SecureCloud | Run from Git Bash. Default and --plan are read-only.
# --apply requires interactive confirmation. --include-kms is separate opt-in.
# Keep shared monitoring, audit logs, local SSH keys, evidence and .state.
# Only the disposable test object app/test.txt (all versions) is in scope.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
stop() { echo "[STOP] $*" >&2; exit 1; }
mode=plan
kms=no
case "${1:---plan}" in
    --plan) ;;
    --apply) mode=apply ;;
    *) stop "Usage: bash scripts/cleanup.sh [--plan|--apply] [--include-kms]" ;;
esac
[[ $# -le 2 ]] || stop "Too many arguments"
if (( $# == 2 )); then
    [[ $2 == --include-kms ]] || stop "Unknown option"
    kms=yes
fi
initialize_project
export AWS_PAGER="" MSYS2_ARG_CONV_EXCL="*"
api() { aws "$@" --region "$AWS_REGION" --output json | tr -d '\r'; }
read_id() {
    local file="$STATE_DIR/$1" id
    [[ -s $file && ! -L $file ]] || stop "Missing or linked state: $1"
    id=$(tr -d '\r' <"$file")
    [[ $id =~ ^[A-Za-z0-9.:/_-]+$ ]] || stop "Invalid state: $1"
    printf '%s' "$id"
}
verify_account() {
    local who
    who=$(api sts get-caller-identity | jq -er .Account | tr -d '\r')
    [[ "$who" =~ ^[0-9]{12}$ && $who == "$ACCOUNT_ID" &&
       "$PROJECT_NAME" == 4l1-securecloud && "$AWS_REGION" == eu-north-1 &&
       "$trail" == "arn:aws:cloudtrail:$AWS_REGION:$who:trail/$TRAIL_NAME" &&
       "$bucket" == "$PROJECT_NAME-app-$who-$AWS_REGION" && "$bucket" != "$logs" &&
       "$arn" == "arn:aws:kms:$AWS_REGION:$who:key/$kid" &&
       "$POLICY_NAME" == "$PROJECT_NAME-s3-policy" ]] || stop "Account, project, region or state mismatch"
}
trail=$(read_id trail-arn)
bucket=$(read_id app-bucket)
logs=$(read_id log-bucket)
detector=$(read_id detector-id)
kid=$(read_id kms-key-id)
arn=$(read_id kms-key-arn)
iid=$(read_id instance-id)
vpc=$(read_id vpc-id)
sg=$(read_id sg-id)
igw=$(read_id igw-id)
keypair=$(read_id key-id)
pub=$(read_id public-subnet-id)
priv=$(read_id private-subnet-id)
prt=$(read_id public-rt-id)
irt=$(read_id private-rt-id)
rid=$(read_id iam-role-id)
pid=$(read_id iam-profile-id)
[[ $pub != "$priv" && $prt != "$irt" ]] || stop "Duplicate network state"
verify_account
echo "===== $PROJECT_NAME | $ACCOUNT_ID | $AWS_REGION | $mode ====="

# Only a specific not-found response means absent. Permission errors stop the run.
lookup() {
    local code=$1 data
    shift
    if data=$(api "$@" 2>&1); then
        jq -ce 'select(type=="object")' <<< "$data" | tr -d '\r'
    elif [[ "$data" == *"($code)"* ]]; then
        echo MISSING
    else
        stop "$data"
    fi
}
# Store argument boundaries without eval. Build the entire plan before any write.
declare -a plan=()
queue() { plan+=("$#" "$@"); }
check() {
    jq -e --arg p "$PROJECT_NAME" --arg v "$vpc" --arg i "$iid" --arg owner "$ACCOUNT_ID" \
       'def tagged: any(.Tags[]?; .Key=="Project" and .Value==$p); '"$2" \
       <<< "$1" >/dev/null || stop "Unverified or shared resource: $3"
}
# Filter by the saved ID first, then require the deployment tag and relationships.
resource() {
    local op=$1 field=$2 id=$3 path=$4 filter=$5 data
    data=$(api ec2 "describe-$op" --filters "Name=$field,Values=$id" |
        jq -ce "[$path] | if length>1 then error(\"ambiguous ID\") else .[0] // {} end" | tr -d '\r') || stop "Cannot read $id"
    if [[ $data != '{}' ]]; then
        check "$data" "tagged and ($filter)" "$id"
        echo "[FOUND] $op  $id" >&2
    fi
    printf '%s' "$data"
}
network_pair() {
    local subnet=$1 table=$2 sn rt assoc
    sn=$(resource subnets subnet-id "$subnet" '.Subnets[]' '.VpcId==$v and .OwnerId==$owner')
    rt=$(resource route-tables route-table-id "$table" '.RouteTables[]' '.VpcId==$v and .OwnerId==$owner')
    if [[ $rt != '{}' ]]; then
        jq -e --arg s "$subnet" 'all(.Associations[]; .Main==false and .SubnetId==$s)' <<<"$rt" >/dev/null ||
            stop "Main or shared route table: $table"
        assoc=$(jq -r '.Associations[].RouteTableAssociationId' <<<"$rt" | tr -d '\r')
        if [[ -n $assoc ]]; then queue ec2 disassociate-route-table --association-id "$assoc"; fi
        queue ec2 delete-route-table --route-table-id "$table"
    fi
    if [[ $sn != '{}' ]]; then queue ec2 delete-subnet --subnet-id "$subnet"; fi
}
compute_network() {
    local vm vol data
    vm=$(resource instances instance-id "$iid" \
        '.Reservations[].Instances[] | select(.State.Name!="terminated")' '.VpcId==$v')
    if [[ $vm != '{}' ]]; then
        jq -e --arg s "$pub" --arg g "$sg" '
          .SubnetId==$s and [.SecurityGroups[].GroupId]==[$g] and
          (.NetworkInterfaces|length)==1 and (.BlockDeviceMappings|length)==1 and
          .BlockDeviceMappings[0].DeviceName==.RootDeviceName and
          .BlockDeviceMappings[0].Ebs.DeleteOnTermination==true' <<<"$vm" >/dev/null ||
            stop "Unexpected instance attachments"
        vol=$(jq -er '.BlockDeviceMappings[0].Ebs.VolumeId' <<<"$vm" | tr -d '\r')
        data=$(resource volumes volume-id "$vol" '.Volumes[]' '[.Attachments[].InstanceId]==[$i]')
        [[ $data != '{}' ]] || stop "Cannot confirm root volume"
        queue ec2 terminate-instances --instance-ids "$iid"
        queue ec2 wait instance-terminated --instance-ids "$iid"
    fi
    data=$(api ec2 describe-network-interfaces --filters "Name=vpc-id,Values=$vpc")
    check "$data" 'all(.NetworkInterfaces[]; .Attachment.InstanceId==$i)' "other network interfaces in $vpc"
    data=$(resource key-pairs key-pair-id "$keypair" '.KeyPairs[]' 'true')
    if [[ $data != '{}' ]]; then
        [[ $(jq -r '.KeyName' <<<"$data" | tr -d '\r') == "$KEY_NAME" ]] || stop "Key name mismatch"
        queue ec2 delete-key-pair --key-pair-id "$keypair"
    fi
    data=$(resource security-groups group-id "$sg" '.SecurityGroups[]' '.VpcId==$v and .OwnerId==$owner and .GroupName!="default"')
    if [[ $data != '{}' ]]; then queue ec2 delete-security-group --group-id "$sg"; fi
    network_pair "$pub" "$prt"
    network_pair "$priv" "$irt"
    data=$(resource internet-gateways internet-gateway-id "$igw" '.InternetGateways[]' \
        '.OwnerId==$owner and all(.Attachments[]; .VpcId==$v)')
    if [[ $data != '{}' ]]; then
        if jq -e '.Attachments|length>0' <<<"$data" >/dev/null; then
            queue ec2 detach-internet-gateway --internet-gateway-id "$igw" --vpc-id "$vpc"
        fi
        queue ec2 delete-internet-gateway --internet-gateway-id "$igw"
    fi
    data=$(resource vpcs vpc-id "$vpc" '.Vpcs[]' '.IsDefault==false and .OwnerId==$owner')
    if [[ $data != '{}' ]]; then queue ec2 delete-vpc --vpc-id "$vpc"; fi
}
identity() {
    local profile role data
    profile=$(lookup NoSuchEntity iam get-instance-profile --instance-profile-name "$INSTANCE_PROFILE")
    role=$(lookup NoSuchEntity iam get-role --role-name "$ROLE_NAME")
    if [[ $profile != MISSING ]]; then
        check "$profile" '.InstanceProfile|tagged' "$INSTANCE_PROFILE"
        jq -e --arg id "$pid" --arg r "$rid" '.InstanceProfile |
            .InstanceProfileId==$id and all(.Roles[]; .RoleId==$r)' <<<"$profile" >/dev/null ||
            stop "Unexpected IAM profile or role"
        data=$(api ec2 describe-iam-instance-profile-associations)
        jq -e --arg id "$pid" --arg i "$iid" 'all(.IamInstanceProfileAssociations[];
            .IamInstanceProfile.Id!=$id or .State=="disassociated" or .InstanceId==$i)' <<<"$data" >/dev/null ||
            stop "Shared IAM profile"
        echo "[FOUND] IAM profile  $INSTANCE_PROFILE"
        if jq -e '.InstanceProfile.Roles|length>0' <<<"$profile" >/dev/null; then
            queue iam remove-role-from-instance-profile --instance-profile-name "$INSTANCE_PROFILE" --role-name "$ROLE_NAME"
        fi
        queue iam delete-instance-profile --instance-profile-name "$INSTANCE_PROFILE"
    fi
    if [[ $role != MISSING ]]; then
        check "$role" '.Role|tagged' "$ROLE_NAME"
        [[ $(jq -r .Role.RoleId <<<"$role" | tr -d '\r') == "$rid" ]] || stop "IAM role ID changed"
        data=$(api iam list-instance-profiles-for-role --role-name "$ROLE_NAME")
        jq -e --arg id "$pid" 'all(.InstanceProfiles[]; .InstanceProfileId==$id)' <<<"$data" >/dev/null || stop "Shared IAM role"
        data=$(api iam list-attached-role-policies --role-name "$ROLE_NAME")
        check "$data" '.AttachedPolicies==[]' "unexpected IAM managed policies"
        data=$(api iam list-role-policies --role-name "$ROLE_NAME")
        jq -e --arg n "$POLICY_NAME" 'all(.PolicyNames[]; .==$n)' <<<"$data" >/dev/null || stop "Unexpected IAM inline policy"
        echo "[FOUND] IAM role  $ROLE_NAME"
        if jq -e '.PolicyNames|length>0' <<<"$data" >/dev/null; then
            queue iam delete-role-policy --role-name "$ROLE_NAME" --policy-name "$POLICY_NAME"
        fi
        queue iam delete-role --role-name "$ROLE_NAME"
    fi
}
storage() {
    local data versions cfg id
    local opts=(--bucket "$bucket" --expected-bucket-owner "$ACCOUNT_ID")
    data=$(lookup NoSuchBucket s3api list-object-versions "${opts[@]}")
    if [[ $data != MISSING ]]; then
        cfg=$(api s3api get-bucket-encryption "${opts[@]}")
        jq -e --arg k "$arn" '.ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault |
            .SSEAlgorithm=="aws:kms" and .KMSMasterKeyID==$k' <<<"$cfg" >/dev/null || stop "Application key mismatch"
        versions=$(jq -ce '[(.Versions[]?,.DeleteMarkers[]?)] |
            if all(.[]; .Key=="app/test.txt" and (.VersionId|type=="string" and length>0))
            then map(.VersionId) else error("Unexpected S3 data. Retain bucket and review.") end' <<<"$data" | tr -d '\r')
        echo "[FOUND] S3 $bucket | app/test.txt versions and markers: $(jq length <<<"$versions" | tr -d '\r')"
        while IFS= read -r id; do
            [[ -n $id ]] || continue
            queue s3api delete-object "${opts[@]}" --key app/test.txt "--version-id=$id"
        done < <(jq -r '.[]' <<<"$versions" | tr -d '\r')
        queue s3api delete-bucket "${opts[@]}"
    fi
    data=$(lookup NotFoundException kms describe-key --key-id "$kid")
    if [[ $data != MISSING ]]; then
        jq -e --arg a "$arn" '.KeyMetadata | .Arn==$a and .KeyManager=="CUSTOMER"' <<<"$data" >/dev/null || stop "Unexpected KMS key"
        echo "[KMS] $kid | $(jq -r .KeyMetadata.KeyState <<<"$data" | tr -d '\r')"
        if [[ $kms == yes ]] && ! jq -e '.KeyMetadata.KeyState=="PendingDeletion"' <<<"$data" >/dev/null; then
            data=$(api kms list-resource-tags --key-id "$kid")
            check "$data" 'any(.Tags[]; .TagKey=="Project" and .TagValue==$p)' "KMS project tag"
            data=$(api kms list-aliases --key-id "$kid")
            jq -e --arg a "$KMS_ALIAS" '[.Aliases[].AliasName]==[$a]' <<<"$data" >/dev/null || stop "Unexpected KMS aliases"
            echo "[WARNING] KMS becomes unusable immediately. Confirm no other data depends on it."
            queue kms schedule-key-deletion --key-id "$kid" --pending-window-in-days 30
        fi
    fi
}
inventory() {
    plan=()
    compute_network
    identity
    storage
    echo "[RETAIN] CloudTrail $trail"
    echo "[RETAIN] Log bucket $logs | GuardDuty $detector"
    if [[ $kms == no ]]; then echo "[RETAIN] KMS key and alias if present"; fi
    echo "[RETAIN] Local evidence, .state and SSH files"
}
show_plan() {
    local n=0 size
    while ((n < ${#plan[@]})); do
        size=${plan[n]}
        n=$((n+1))
        printf '[PLAN] %s %s\n' "${plan[n]}" "${plan[n+1]}"
        n=$((n+size))
    done
}
inventory
if [[ $mode == plan ]]; then
    show_plan
    echo "[OK] Read-only preview. No AWS changes requested."
    exit 0
fi
(( ${#plan[@]} )) || { echo "No planned actions."; exit 0; }
show_plan
[[ -t 0 ]] || stop "Interactive confirmation required"
phrase="DELETE $PROJECT_NAME $ACCOUNT_ID $AWS_REGION"
if [[ $kms == yes ]]; then phrase+=" KMS"; fi
echo "Permanent deletion of the listed lab resources, root disk and test file versions."
read -r -p "Type '$phrase' to proceed: " answer
[[ $answer == "$phrase" ]] || stop "Cancelled"
original=$(printf '%q ' "${plan[@]}")
verify_account
inventory
[[ $(printf '%q ' "${plan[@]}") == "$original" ]] || stop "Plan changed. Review again."
n=0
rc=0
while ((n < ${#plan[@]})); do
    size=${plan[n]}
    n=$((n+1))
    echo "[RUN] ${plan[n]} ${plan[n+1]}"
    if ! api "${plan[@]:n:size}" >/dev/null; then
        echo "[ERROR] Stopping writes. Review remaining resources." >&2
        rc=1
        break
    fi
    n=$((n+size))
done
echo "===== Remaining scope | live recheck ====="
kms=no
inventory
if (( ${#plan[@]} )); then
    show_plan
    echo "[REVIEW] Some resources remain. Check dependencies and rerun --plan."
    rc=1
fi
api ec2 describe-volumes --filters "Name=tag:Project,Values=$PROJECT_NAME" |
    jq -r '.Volumes[] | "[REVIEW] EBS \(.VolumeId) \(.State)"'
exit "$rc"
