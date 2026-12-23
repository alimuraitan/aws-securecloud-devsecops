#!/usr/bin/env bash

set -euo pipefail

# Project paths
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if command -v cygpath >/dev/null 2>&1; then
    PROJECT_ROOT="$(cygpath -m "$PROJECT_ROOT")"
fi
CONFIG_FILE="$PROJECT_ROOT/config/project.conf"
STATE_DIR="$PROJECT_ROOT/.state"

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "[ERROR] Project configuration not found." >&2
    exit 1
fi

source "$CONFIG_FILE"

export AWS_PROFILE
export AWS_REGION
export AWS_PAGER=""
export MSYS_NO_PATHCONV=1

# Console messages
info() {
    printf '[INFO] %s\n' "$*" >&2
}

success() {
    printf '[OK] %s\n' "$*" >&2
}

fail() {
    printf '[ERROR] %s\n' "$*" >&2
    exit 1
}

# Required command-line tools
check_dependencies() {
    local tool

    for tool in aws jq curl; do
        command -v "$tool" >/dev/null 2>&1 ||
            fail "$tool is not installed."
    done

    success "Required tools available."
}

# AWS session validation
check_identity() {
    ACCOUNT_ID=$(aws sts get-caller-identity \
        --query Account \
        --output text) ||
        fail "AWS authentication failed."

    ACCOUNT_ID="${ACCOUNT_ID//$'\r'/}"

    [[ "$ACCOUNT_ID" =~ ^[0-9]{12}$ ]] ||
        fail "Invalid AWS account ID."

    success "AWS session verified."
    info "Profile: $AWS_PROFILE"
    info "Region: $AWS_REGION"
}

# Resolve the latest Amazon Linux 2023 image
get_ami() {
    local ami

    ami=$(aws ssm get-parameter \
        --name "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64" \
        --query Parameter.Value \
        --output text) ||
        fail "Unable to retrieve AMI."

    ami="${ami//$'\r'/}"

    [[ "$ami" =~ ^ami-[0-9a-f]+$ ]] ||
        fail "Invalid AMI ID."

    printf '%s\n' "$ami"
}

# Local deployment state
initialize_state() {
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
}

# Shared initialization
initialize_project() {
    check_dependencies
    check_identity
    initialize_state
}
