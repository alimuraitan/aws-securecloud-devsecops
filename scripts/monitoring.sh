#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

initialize_project

LOG_BUCKET="${PROJECT_NAME}-logs-${ACCOUNT_ID}-${AWS_REGION}"
TRAIL_ARN="arn:aws:cloudtrail:${AWS_REGION}:${ACCOUNT_ID}:trail/${TRAIL_NAME}"
POLICY_FILE="$STATE_DIR/cloudtrail-bucket-policy.json"

create_log_bucket() {
    info "Preparing CloudTrail storage."

    if [[ -f "$STATE_DIR/log-bucket" ]]; then
        [[ "$(cat "$STATE_DIR/log-bucket")" == "$LOG_BUCKET" ]] ||
            fail "Log bucket state mismatch."

        aws s3api head-bucket \
            --bucket "$LOG_BUCKET" \
            --expected-bucket-owner "$ACCOUNT_ID" \
            >/dev/null

        info "Using existing project log bucket."
    else
        aws s3api create-bucket \
            --bucket "$LOG_BUCKET" \
            --region "$AWS_REGION" \
            --create-bucket-configuration \
            "LocationConstraint=$AWS_REGION" \
            >/dev/null

        printf '%s\n' "$LOG_BUCKET" > "$STATE_DIR/log-bucket"

        success "Log bucket created."
    fi

    aws s3api put-public-access-block \
        --bucket "$LOG_BUCKET" \
        --expected-bucket-owner "$ACCOUNT_ID" \
        --public-access-block-configuration \
        "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

    success "Public access blocked."
}

configure_bucket_policy() {
    info "Applying CloudTrail bucket policy."

    cat > "$POLICY_FILE" <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudTrailAclCheck",
      "Effect": "Allow",
      "Principal": {
        "Service": "cloudtrail.amazonaws.com"
      },
      "Action": "s3:GetBucketAcl",
      "Resource": "arn:aws:s3:::$LOG_BUCKET",
      "Condition": {
        "StringEquals": {
          "aws:SourceArn": "$TRAIL_ARN"
        }
      }
    },
    {
      "Sid": "CloudTrailWrite",
      "Effect": "Allow",
      "Principal": {
        "Service": "cloudtrail.amazonaws.com"
      },
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::$LOG_BUCKET/AWSLogs/$ACCOUNT_ID/*",
      "Condition": {
        "StringEquals": {
          "s3:x-amz-acl": "bucket-owner-full-control",
          "aws:SourceArn": "$TRAIL_ARN"
        }
      }
    }
  ]
}
EOF

    jq empty "$POLICY_FILE"

    aws s3api put-bucket-policy \
        --bucket "$LOG_BUCKET" \
        --expected-bucket-owner "$ACCOUNT_ID" \
        --policy "file://$POLICY_FILE"

    success "CloudTrail bucket policy applied."
}

create_trail() {
    info "Configuring CloudTrail."

    if [[ -f "$STATE_DIR/trail-arn" ]]; then
        [[ "$(cat "$STATE_DIR/trail-arn")" == "$TRAIL_ARN" ]] ||
            fail "Trail state mismatch."

        local existing_bucket

        existing_bucket=$(aws cloudtrail get-trail \
            --name "$TRAIL_ARN" \
            --query 'Trail.S3BucketName' \
            --output text)

        [[ "${existing_bucket//$'\r'/}" == "$LOG_BUCKET" ]] ||
            fail "Existing trail uses another bucket."

        info "Using existing project trail."
    else
        aws cloudtrail create-trail \
            --name "$TRAIL_NAME" \
            --s3-bucket-name "$LOG_BUCKET" \
            --is-multi-region-trail \
            --include-global-service-events \
            --enable-log-file-validation \
            --tags-list \
            "Key=Project,Value=$PROJECT_NAME" \
            "Key=Owner,Value=$PROJECT_OWNER" \
            >/dev/null

        printf '%s\n' "$TRAIL_ARN" > "$STATE_DIR/trail-arn"

        success "Multi-region trail created."
    fi
}

enable_logging() {
    info "Enabling management event logging."

    aws cloudtrail put-event-selectors \
        --trail-name "$TRAIL_ARN" \
        --event-selectors \
        '[{"ReadWriteType":"All","IncludeManagementEvents":true}]' \
        >/dev/null

    aws cloudtrail start-logging \
        --name "$TRAIL_ARN"

    success "CloudTrail logging requested."
}

verify_logging() {
    local status

    status=$(aws cloudtrail get-trail-status \
        --name "$TRAIL_ARN" \
        --query IsLogging \
        --output text)

    [[ "${status//$'\r'/}" == "True" ]] ||
        fail "CloudTrail logging is not active."

    success "CloudTrail logging is active."

    printf '\n'
    printf 'Project    : %s\n' "$PROJECT_NAME"
    printf 'Trail      : %s\n' "$TRAIL_NAME"
    printf 'Log Bucket : %s\n' "$LOG_BUCKET"
    printf 'Region     : %s\n' "$AWS_REGION"
    printf 'Logging    : Enabled\n'
}

main() {
    create_log_bucket
    configure_bucket_policy
    create_trail
    enable_logging
    verify_logging
}

main
