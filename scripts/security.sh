#!/usr/bin/env bash
# 4L1 SecureCloud | IAM, private S3 storage and SSE-KMS. Run with --apply.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh

aws_json() { aws "$@" --output json | tr -d '\r'; }
saved() { tr -d '\r' < "$STATE_DIR/$1"; }
instance() {
    aws_json ec2 describe-instances --instance-ids "$iid" \
      --filters "Name=tag:Project,Values=$PROJECT_NAME" \
      --query 'Reservations[0].Instances[0]'
}
remember_id() {
    local id
    id=$(jq -er "$2 | select(type==\"string\" and length>0)" | tr -d '\r')
    printf '%s\n' "$id" > "$STATE_DIR/$1"
}

prepare_identity() {
    # Only reuse resources whose immutable IDs we recorded at creation.
    if [[ ! -e "$STATE_DIR/iam-role-id" ]]; then
        info "Creating $ROLE_NAME"
        aws_json iam create-role --role-name "$ROLE_NAME" \
          --assume-role-policy-document "$trust" --tags "$tag" |
          remember_id iam-role-id '.Role.RoleId'
    fi
    aws_json iam get-role --role-name "$ROLE_NAME" |
      jq -e --arg id "$(saved iam-role-id)" --arg project "$PROJECT_NAME" \
        --argjson trust "$trust" '.Role | .RoleId==$id and
        any(.Tags[]; .Key=="Project" and .Value==$project) and
        .AssumeRolePolicyDocument==$trust' >/dev/null ||
      fail "Role ID, project tag or trust policy mismatch."
    aws_json iam list-attached-role-policies --role-name "$ROLE_NAME" |
      jq -e '.AttachedPolicies==[]' >/dev/null || fail "Unexpected managed policy."
    local names
    names=$(aws_json iam list-role-policies --role-name "$ROLE_NAME")
    has_policy=no
    if ! jq -e '.PolicyNames==[]' <<< "$names" >/dev/null; then
        jq -e --arg n "$POLICY_NAME" '.PolicyNames==[$n]' <<< "$names" >/dev/null ||
            fail "Unexpected inline policy."
        [[ -s "$STATE_DIR/kms-key-id" && -s "$STATE_DIR/app-bucket" ]] ||
            fail "Existing policy without storage state."
        has_policy=yes
    fi
    success "EC2 trust verified"

    if [[ ! -e "$STATE_DIR/iam-profile-id" ]]; then
        info "Creating $INSTANCE_PROFILE"
        aws_json iam create-instance-profile --instance-profile-name "$INSTANCE_PROFILE" \
          --tags "$tag" | remember_id iam-profile-id '.InstanceProfile.InstanceProfileId'
    fi
    local data
    data=$(profile_data)
    jq -e --arg id "$(saved iam-profile-id)" --arg project "$PROJECT_NAME" \
      '.InstanceProfile | .InstanceProfileId==$id and
       any(.Tags[]; .Key=="Project" and .Value==$project)' <<< "$data" >/dev/null ||
      fail "Profile ID or project tag mismatch."
    if jq -e '.InstanceProfile.Roles==[]' <<< "$data" >/dev/null; then
        aws_json iam add-role-to-instance-profile \
          --instance-profile-name "$INSTANCE_PROFILE" --role-name "$ROLE_NAME"
    fi
    for attempt in {1..12}; do
        data=$(profile_data)
        if jq -e --arg role "$(saved iam-role-id)" --arg profile "$(saved iam-profile-id)" \
          '.InstanceProfile | .InstanceProfileId==$profile and [.Roles[].RoleId]==[$role]' \
          <<< "$data" >/dev/null; then
            success "Verified $ROLE_NAME in $INSTANCE_PROFILE"
            return 0
        fi
        sleep 3
    done
    fail "Profile membership not verified. Check IAM before retrying."
}
profile_data() {
    aws_json iam get-instance-profile --instance-profile-name "$INSTANCE_PROFILE"
}
attach_identity() {
    local error data attempt
    if [[ -z "$current" ]]; then
        for attempt in {1..10}; do
            if error=$(aws_json ec2 associate-iam-instance-profile \
              --instance-id "$iid" --iam-instance-profile "Name=$INSTANCE_PROFILE" 2>&1); then
                break
            fi
            if [[ "$error" != *InvalidParameterValue* || "$attempt" == 10 ]]; then
                fail "$error"
            fi
            sleep 4
        done
    fi
    for attempt in {1..15}; do
        data=$(aws_json ec2 describe-iam-instance-profile-associations \
            --filters "Name=instance-id,Values=$iid" "Name=state,Values=associated")
        if jq -e --arg arn "$expected" --arg id "$(saved iam-profile-id)" \
          'any(.IamInstanceProfileAssociations[]; .IamInstanceProfile.Arn==$arn and
            .IamInstanceProfile.Id==$id and .State=="associated")' <<< "$data" >/dev/null; then
            success "IAM profile associated with $iid"
            printf 'Role    %s\nProfile %s\n' "$ROLE_NAME" "$expected"
            return 0
        fi
        sleep 3
    done
    fail "Association not confirmed. Check EC2 before retrying."
}

# Data resources are separate from the CloudTrail log bucket.
bucket_api() {
    local op=$1
    shift
    aws_json s3api "$op" --bucket "$bucket" --expected-bucket-owner "$ACCOUNT_ID" "$@"
}
prepare_bucket() {
    if [[ ! -e "$STATE_DIR/app-bucket" ]]; then
        info "Creating private application bucket $bucket"
        aws_json s3api create-bucket --bucket "$bucket" \
          --create-bucket-configuration "LocationConstraint=$AWS_REGION" \
          --object-ownership BucketOwnerEnforced >/dev/null
        printf '%s\n' "$bucket" > "$STATE_DIR/app-bucket"
    fi
    [[ "$(saved app-bucket)" == "$bucket" ]] || fail "Bucket state mismatch."
    bucket_api head-bucket >/dev/null
    bucket_api put-public-access-block --public-access-block-configuration \
      'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'
    bucket_api put-bucket-versioning --versioning-configuration Status=Enabled
    bucket_api get-public-access-block | jq -e '.PublicAccessBlockConfiguration |
      .BlockPublicAcls and .IgnorePublicAcls and .BlockPublicPolicy and .RestrictPublicBuckets' >/dev/null
    bucket_api get-bucket-versioning | jq -e '.Status=="Enabled"' >/dev/null
    success "All four public access blocks and versioning enabled"
}

prepare_key() {
    local target meta
    target=$(aws_json kms list-aliases | jq -r --arg alias "$KMS_ALIAS" \
        '.Aliases[] | select(.AliasName==$alias) | .TargetKeyId' | tr -d '\r')
    # Keep account administration available. Limit cryptographic use to S3 app objects.
    key_policy=$(jq -cn --arg root "arn:aws:iam::$ACCOUNT_ID:root" \
      --arg via "$via" --arg objects "$objects" '
      def deny($sid;$cond): {Sid:$sid,Effect:"Deny",Principal:"*",Resource:"*",
        Action:["kms:Decrypt","kms:Encrypt","kms:GenerateDataKey*","kms:ReEncrypt*"],Condition:$cond};
      {Version:"2012-10-17",Statement:[
        {Sid:"AccountAdministration",Effect:"Allow",Principal:{AWS:$root},Action:"kms:*",Resource:"*"},
        deny("OnlyThroughRegionalS3";{StringNotEquals:{"kms:ViaService":$via}}),
        deny("OnlyApplicationObjects";{StringNotLike:{"kms:EncryptionContext:aws:s3:arn":$objects}})
      ]}' | tr -d '\r')
    if [[ ! -e "$STATE_DIR/kms-key-id" ]]; then
        [[ -z "$target" ]] || fail "Alias already exists without local key state."
        info "Creating one customer-managed KMS key"
        aws_json kms create-key --description "$PROJECT_NAME application data" \
          --tags "TagKey=Project,TagValue=$PROJECT_NAME" --policy "$key_policy" |
          remember_id kms-key-id '.KeyMetadata.KeyId'
    fi
    kid=$(saved kms-key-id)
    arn="arn:aws:kms:$AWS_REGION:$ACCOUNT_ID:key/$kid"
    [[ -z "$target" || "$target" == "$kid" ]] || fail "Alias points to another key."
    meta=$(aws_json kms describe-key --key-id "$kid")
    jq -e --arg arn "$arn" '.KeyMetadata | .Arn==$arn and .KeyState=="Enabled" and
      .KeyManager=="CUSTOMER" and .KeyUsage=="ENCRYPT_DECRYPT"' <<< "$meta" >/dev/null ||
      fail "Check KMS key ownership and status."
    aws_json kms list-resource-tags --key-id "$kid" | jq -e --arg p "$PROJECT_NAME" \
      'any(.Tags[]; .TagKey=="Project" and .TagValue==$p)' >/dev/null || fail "KMS tag mismatch."
    aws_json kms get-key-policy --key-id "$kid" --policy-name default |
      jq -e --argjson want "$key_policy" '(.Policy|fromjson)==$want' >/dev/null ||
      fail "KMS policy differs. No existing key policy was overwritten."
    if [[ -z "$target" ]]; then
        aws_json kms create-alias --alias-name "$KMS_ALIAS" --target-key-id "$kid"
    fi
    printf '%s\n' "$arn" > "$STATE_DIR/kms-key-arn"
    success "KMS enabled: $KMS_ALIAS ($kid)"
}

configure_storage() {
    local encryption policy
    # Without Bucket Keys the KMS encryption context contains each object ARN.
    encryption=$(jq -cn --arg k "$arn" '{Rules:[{BucketKeyEnabled:false,
      ApplyServerSideEncryptionByDefault:{SSEAlgorithm:"aws:kms",KMSMasterKeyID:$k}}]}' | tr -d '\r')
    bucket_api put-bucket-encryption --server-side-encryption-configuration "$encryption"
    bucket_api get-bucket-encryption | jq -e --arg k "$arn" '
      .ServerSideEncryptionConfiguration.Rules[0] |
      .BucketKeyEnabled!=true and (.ApplyServerSideEncryptionByDefault |
      .SSEAlgorithm=="aws:kms" and .KMSMasterKeyID==$k)' >/dev/null
    # Allow headerless uploads to inherit the default. Reject explicit overrides.
    policy=$(jq -cn --arg b "$base" --arg k "$arn" '
      def deny($sid;$c): {Sid:$sid,Effect:"Deny",Principal:"*",Action:"s3:PutObject",
        Resource:($b+"/*"),Condition:$c};
      "s3:x-amz-server-side-encryption" as $alg |
      "s3:x-amz-server-side-encryption-aws-kms-key-id" as $key |
      {Version:"2012-10-17",Statement:[
        {Sid:"RequireTLS",Effect:"Deny",Principal:"*",Action:"s3:*",Resource:[$b,($b+"/*")],
          Condition:{Bool:{"aws:SecureTransport":"false"}}},
        deny("DenyOtherAlgorithms";{Null:{($alg):"false"},StringNotEquals:{($alg):"aws:kms"}}),
        deny("DenyOtherKeys";{Null:{($key):"false"},StringNotEquals:{($key):$k}}),
        deny("DenyUnspecifiedExplicitKey";{StringEquals:{($alg):"aws:kms"},Null:{($key):"true"}}),
        deny("DenyCustomerHeaders";{Null:{"s3:x-amz-server-side-encryption-customer-algorithm":"false"}})
      ]}' | tr -d '\r')
    local existing
    if existing=$(bucket_api get-bucket-policy 2>&1); then
        jq -e --argjson want "$policy" '(.Policy|fromjson)==$want' <<< "$existing" >/dev/null ||
            fail "Existing bucket policy differs. Review before changing."
    else
        [[ "$existing" == *NoSuchBucketPolicy* ]] || fail "$existing"
        bucket_api put-bucket-policy --policy "$policy"
    fi
    bucket_api get-bucket-policy-status | jq -e '.PolicyStatus.IsPublic==false' >/dev/null
    success "Private bucket policy and default SSE-KMS verified"
    jq . <<< "$policy" | tr -d '\r' > "$STATE_DIR/bucket-policy.json"
    jq . <<< "$key_policy" | tr -d '\r' > "$STATE_DIR/key-policy.json"
}
grant_application_access() {
    local doc
    doc=$(jq -cn --arg b "$base" --arg objects "$objects" --arg k "$arn" --arg via "$via" '
      {Version:"2012-10-17",Statement:[
        {Sid:"ListApplicationPrefix",Effect:"Allow",Action:"s3:ListBucket",Resource:$b,
          Condition:{StringLike:{"s3:prefix":"app/*"}}},
        {Sid:"ReadWriteApplicationObjects",Effect:"Allow",Action:["s3:GetObject","s3:PutObject"],Resource:$objects},
        {Sid:"UseApplicationKeyThroughS3",Effect:"Allow",Action:["kms:GenerateDataKey","kms:Decrypt"],
          Resource:$k,Condition:{StringEquals:{"kms:ViaService":$via},
          StringLike:{"kms:EncryptionContext:aws:s3:arn":$objects}}}
      ]}' | tr -d '\r')
    if [[ "$has_policy" == no ]]; then
        aws_json iam put-role-policy --role-name "$ROLE_NAME" --policy-name "$POLICY_NAME" \
          --policy-document "$doc"
    fi
    aws_json iam get-role-policy --role-name "$ROLE_NAME" --policy-name "$POLICY_NAME" |
      jq -e --argjson want "$doc" '.PolicyDocument==$want' >/dev/null ||
      fail "Role policy not confirmed. Review IAM or retry after propagation."
    jq . <<< "$doc" | tr -d '\r' > "$STATE_DIR/ec2-s3-policy.json"
    success "Verified inline policy $POLICY_NAME for s3://$bucket/app/"
    printf 'Expected SSEKMSKeyId %s\n' "$arn"
}

main() {
    [[ "$#" == 1 && "$1" == --apply ]] || {
        echo "Run bash scripts/security.sh --apply to configure IAM, S3 and a billable KMS key."
        exit 2
    }
    initialize_project
    [[ "$(saved trail-arn)" == "arn:aws:cloudtrail:$AWS_REGION:$ACCOUNT_ID:trail/$TRAIL_NAME" ]] ||
        fail "Account or region mismatch."
    iid=$(saved instance-id)
    expected="arn:aws:iam::$ACCOUNT_ID:instance-profile/$INSTANCE_PROFILE"
    local data
    data=$(instance)
    jq -e --arg vpc "$(saved vpc-id)" --arg id "$iid" '.InstanceId==$id and
      .VpcId==$vpc and .State.Name=="running" and .MetadataOptions.HttpTokens=="required"
      and .MetadataOptions.HttpEndpoint=="enabled"' <<< "$data" >/dev/null ||
        fail "Check instance, project tag, VPC, state and IMDSv2."
    current=$(jq -r '.IamInstanceProfile.Arn // empty' <<< "$data" | tr -d '\r')
    if [[ -n "$current" ]]; then
        [[ "$current" == "$expected" && -s "$STATE_DIR/iam-profile-id" && -s "$STATE_DIR/iam-role-id" ]] ||
            fail "An unverified profile is attached. No replacement attempted."
    fi
    success "Verified project instance and IMDSv2"
    tag="Key=Project,Value=$PROJECT_NAME"
    trust='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
    mkdir -p "$PROJECT_ROOT/iam"
    local file="$PROJECT_ROOT/iam/trust-policy.json"
    if [[ -s "$file" ]]; then
        jq -e --argjson t "$trust" '.==$t' < "$file" >/dev/null ||
            fail "Existing iam/trust-policy.json differs. Review before continuing."
    else
        jq . <<< "$trust" | tr -d '\r' > "$file"
    fi
    [[ "$AWS_REGION" == eu-north-1 && "$APP_PREFIX" == app &&
       "$KMS_ALIAS" == "alias/$PROJECT_NAME" && "$POLICY_NAME" == "$PROJECT_NAME-s3-policy" ]] ||
        fail "Check project region, prefix, alias and policy name."
    bucket="$PROJECT_NAME-app-$ACCOUNT_ID-$AWS_REGION"
    base="arn:aws:s3:::$bucket"
    objects="$base/app/*"
    via="s3.$AWS_REGION.amazonaws.com"
    prepare_identity
    attach_identity
    prepare_bucket
    prepare_key
    configure_storage
    grant_application_access
}
main "$@"
