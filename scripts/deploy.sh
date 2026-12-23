#!/usr/bin/env bash
# 4L1 SecureCloud | VPC, subnets and IPv4 routing and web security group
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

verify_account() {
    local expected="arn:aws:cloudtrail:$AWS_REGION:$ACCOUNT_ID:trail/$TRAIL_NAME"
    [[ -s "$STATE_DIR/trail-arn" ]] || fail "CloudTrail state not found."
    [[ "$(<"$STATE_DIR/trail-arn")" == "$expected" ]] ||
        fail "Project account, region or trail mismatch."
    success "Project account and region verified."
}

# Normalize native Windows CLI output before comparing IDs.
ec2() {
    aws ec2 "$@" --output json | tr -d '\r'
}

value() {
    jq -er "$@" | tr -d '\r'
}

# Recover a unique tagged resource after an interrupted run.
# Never create a replacement when a recorded ID cannot be verified.
ensure_resource() {
    local kind=$1 name=$2 file="$STATE_DIR/$3"
    shift 3
    local collection field prefix key items count id tags response
    local filters=("Name=tag:Project,Values=$PROJECT_NAME" "Name=tag:Name,Values=$name")
    case "$kind" in
        vpc) collection=Vpcs; field=Vpc; prefix=vpc ;;
        subnet) collection=Subnets; field=Subnet; prefix=subnet ;;
        internet-gateway) collection=InternetGateways; field=InternetGateway; prefix=igw ;;
        route-table) collection=RouteTables; field=RouteTable; prefix=rtb ;;
        *) fail "Unknown resource type: $kind" ;;
    esac
    if [[ "$kind" == subnet || "$kind" == route-table ]]; then
        filters+=("Name=vpc-id,Values=$VPC_ID")
    fi
    key="${field}Id"
    items=$(ec2 "describe-${kind}s" --filters "${filters[@]}" --query "$collection")
    count=$(value 'if type=="array" then length else error("Invalid AWS response") end' <<< "$items")
    case "$count" in
        0)
            [[ ! -e "$file" ]] || fail "Missing tagged resource for $file. Review state."
            tags="ResourceType=$kind,Tags=[{Key=Name,Value=$name},{Key=Project,Value=$PROJECT_NAME},{Key=Owner,Value=$PROJECT_OWNER},{Key=Environment,Value=$ENVIRONMENT}]"
            info "Creating $name."
            response=$(ec2 "create-$kind" "$@" --tag-specifications "$tags")
            id=$(value --arg f "$field" --arg k "$key" '.[$f][$k]' <<< "$response")
            ;;
        1)
            id=$(value --arg k "$key" '.[0][$k]' <<< "$items")
            if [[ -e "$file" ]]; then
                [[ "$(<"$file")" == "$id" ]] || fail "ID mismatch for $name."
            fi
            info "Reusing $name."
            ;;
        *) fail "Multiple matches for $name. Review tags." ;;
    esac
    [[ "$id" =~ ^$prefix-[0-9a-f]+$ ]] || fail "Invalid ID for $name."
    printf '%s\n' "$id" > "$file"
    printf '%s\n' "$id"
}

create_vpc() {
    VPC_ID=$(ensure_resource vpc "$VPC_NAME" vpc-id --cidr-block "$VPC_CIDR")
    aws ec2 wait vpc-available --vpc-ids "$VPC_ID"
    ec2 describe-vpcs --vpc-ids "$VPC_ID" |
        jq -e --arg cidr "$VPC_CIDR" '
            .Vpcs[0] | .IsDefault == false and .CidrBlock == $cidr
        ' >/dev/null || fail "VPC configuration mismatch."
    ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --enable-dns-support '{"Value":true}'
    ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --enable-dns-hostnames '{"Value":true}'
    success "VPC ready: $VPC_ID"
}

create_subnet() {
    local name=$1 cidr=$2 zone=$3 file=$4 id
    id=$(ensure_resource subnet "$name" "$file" --vpc-id "$VPC_ID" \
        --cidr-block "$cidr" --availability-zone "$zone")
    aws ec2 wait subnet-available --subnet-ids "$id"
    ec2 describe-subnets --subnet-ids "$id" |
        jq -e --arg v "$VPC_ID" --arg c "$cidr" --arg z "$zone" '
            .Subnets[0] | .VpcId==$v and .CidrBlock==$c and .AvailabilityZone==$z
        ' >/dev/null || fail "Subnet mismatch: $name"
    success "$name ready: $id"
}

gateway_state() {
    ec2 describe-internet-gateways --internet-gateway-ids "$IGW_ID" |
        value --arg v "$VPC_ID" '
            .InternetGateways[0].Attachments |
            if .==[] then "detached"
            elif length==1 and .[0].VpcId==$v then .[0].State
            else "foreign" end'
}

create_internet_gateway() {
    local state
    IGW_ID=$(ensure_resource internet-gateway "$IGW_NAME" igw-id)
    state=$(gateway_state)
    case "$state" in
        detached) ec2 attach-internet-gateway --internet-gateway-id "$IGW_ID" --vpc-id "$VPC_ID" ;;
        available|attaching) ;;
        *) fail "Gateway attachment conflict: $state" ;;
    esac
    for attempt in {1..10}; do
        state=$(gateway_state)
        if [[ "$state" == available ]]; then
            success "Gateway attached: $IGW_ID"
            return
        fi
        sleep 2
    done
    fail "Gateway attachment not confirmed."
}

# Never replace another explicit association or modify the main table.
associate_subnet() {
    local subnet=$1 table=$2 current
    current=$(ec2 describe-route-tables --filters "Name=association.subnet-id,Values=$subnet" |
        value '.RouteTables[0].RouteTableId // "none"')
    if [[ "$current" == none ]]; then
        ec2 associate-route-table --subnet-id "$subnet" --route-table-id "$table" >/dev/null
    elif [[ "$current" != "$table" ]]; then
        fail "Unexpected route table for $subnet: $current"
    fi
}

check_table() {
    local table=$1 subnet=$2 role=$3 phase=$4
    ec2 describe-route-tables --route-table-ids "$table" |
        jq -e --arg v "$VPC_ID" --arg s "$subnet" --arg c "$VPC_CIDR" \
            --arg role "$role" --arg phase "$phase" --arg g "$IGW_ID" '
        .RouteTables[0] |
        .VpcId==$v and
        (all(.Associations[]; .Main==false and .SubnetId==$s)) and
        ($phase=="before" or
            ((.Associations|length)==1 and .Associations[0].AssociationState.State=="associated")) and
        (any(.Routes[]; .DestinationCidrBlock==$c and .GatewayId=="local" and .State=="active")) and
        (all(.Routes[]; .State=="active" and (
            (.DestinationCidrBlock==$c and .GatewayId=="local") or
            ($role=="public" and .DestinationCidrBlock=="0.0.0.0/0" and .GatewayId==$g)
        ))) and
        ($role=="private" or $phase=="before" or
            any(.Routes[]; .DestinationCidrBlock=="0.0.0.0/0" and .GatewayId==$g))
    ' >/dev/null
}

configure_routing() {
    local routes
    create_internet_gateway
    PRIVATE_RT_ID=$(ensure_resource route-table "$PRIVATE_RT_NAME" private-rt-id --vpc-id "$VPC_ID")
    PUBLIC_RT_ID=$(ensure_resource route-table "$PUBLIC_RT_NAME" public-rt-id --vpc-id "$VPC_ID")
    [[ "$PRIVATE_RT_ID" != "$PUBLIC_RT_ID" ]] || fail "Route tables must differ."

    check_table "$PRIVATE_RT_ID" "$PRIVATE_SUBNET_ID" private before || fail "Unsafe private table."
    check_table "$PUBLIC_RT_ID" "$PUBLIC_SUBNET_ID" public before || fail "Unexpected public table."
    associate_subnet "$PRIVATE_SUBNET_ID" "$PRIVATE_RT_ID"
    associate_subnet "$PUBLIC_SUBNET_ID" "$PUBLIC_RT_ID"

    routes=$(ec2 describe-route-tables --route-table-ids "$PUBLIC_RT_ID" |
        value '[.RouteTables[0].Routes[] | select(.DestinationCidrBlock=="0.0.0.0/0")] | length')
    if [[ "$routes" == 0 ]]; then
        ec2 create-route --route-table-id "$PUBLIC_RT_ID" \
            --destination-cidr-block 0.0.0.0/0 --gateway-id "$IGW_ID" >/dev/null
    fi

    for attempt in {1..8}; do
        if check_table "$PRIVATE_RT_ID" "$PRIVATE_SUBNET_ID" private after &&
           check_table "$PUBLIC_RT_ID" "$PUBLIC_SUBNET_ID" public after; then
            success "Private subnet verified: local route only."
            success "Public subnet verified: active default route via $IGW_ID."
            return
        fi
        sleep 2
    done
    fail "Route or association verification failed."
}

# Resolve the workstation's public IPv4 before changing AWS resources.
resolve_ssh_source() {
    local ip
    ip=$(curl -4fsS --max-time 12 https://checkip.amazonaws.com | tr -d '\r') ||
        fail "Cannot determine public IPv4."
    jq -en --arg ip "$ip" '
        ($ip | split(".")) as $parts |
        ($parts | length)==4 and
        all($parts[]; test("^(0|[1-9][0-9]{0,2})$") and (tonumber <= 255)) and
        ($parts[0] | tonumber) > 0 and ($parts[0] | tonumber) < 224 and
        $parts[0] != "127"
    ' >/dev/null || fail "Invalid IPv4 response."
    SSH_CIDR="$ip/32"
}

# Detect any inbound permission outside the two expected rules.
missing_ingress() {
    jq -cer --arg ssh "$SSH_CIDR" '
        [[22,$ssh],[80,"0.0.0.0/0"]] as $wanted |
        [ .SecurityGroupRules[] | select(.IsEgress==false) |
          if .IpProtocol=="tcp" and .FromPort==.ToPort and .CidrIpv4
          then [.FromPort,.CidrIpv4] else error("Unexpected ingress type") end
        ] as $actual |
        if ($actual - $wanted | length)>0 then error("Unexpected ingress or changed SSH address")
        else $wanted - $actual end' | tr -d '\r'
}

configure_web_group() {
    local ids tags rules missing port cidr
    ids=$(ec2 describe-security-groups --filters "Name=vpc-id,Values=$VPC_ID" \
        "Name=group-name,Values=$SG_NAME" "Name=tag:Project,Values=$PROJECT_NAME" \
        --query 'SecurityGroups[].GroupId')
    case "$(value 'length' <<< "$ids")" in
        0)
            [[ ! -e "$STATE_DIR/sg-id" ]] || fail "Saved security group missing."
            tags="ResourceType=security-group,Tags=[{Key=Name,Value=$SG_NAME},{Key=Project,Value=$PROJECT_NAME},{Key=Owner,Value=$PROJECT_OWNER},{Key=Environment,Value=$ENVIRONMENT}]"
            SG_ID=$(ec2 create-security-group --vpc-id "$VPC_ID" --group-name "$SG_NAME" \
                --description "Public HTTP and workstation SSH" --tag-specifications "$tags" | value '.GroupId')
            ;;
        1)
            SG_ID=$(value '.[0]' <<< "$ids")
            [[ -s "$STATE_DIR/sg-id" && "$(<"$STATE_DIR/sg-id")" == "$SG_ID" ]] ||
                fail "Unverified existing security group. Review .state/sg-id."
            ;;
        *) fail "Ambiguous security group." ;;
    esac
    [[ "$SG_ID" =~ ^sg-[0-9a-f]+$ ]] || fail "Invalid security group ID."
    printf '%s\n' "$SG_ID" > "$STATE_DIR/sg-id"
    aws ec2 wait security-group-exists --group-ids "$SG_ID"
    rules=$(ec2 describe-security-group-rules --filters "Name=group-id,Values=$SG_ID")
    missing=$(missing_ingress <<< "$rules") || fail "Review existing inbound rules before continuing."
    while read -r port cidr; do
        [[ -n "$port" ]] || continue
        ec2 authorize-security-group-ingress --group-id "$SG_ID" \
            --protocol tcp --port "$port" --cidr "$cidr" >/dev/null
    done < <(jq -r '.[] | @tsv' <<< "$missing" | tr -d '\r')

    for attempt in {1..6}; do
        rules=$(ec2 describe-security-group-rules --filters "Name=group-id,Values=$SG_ID")
        missing=$(missing_ingress <<< "$rules")
        if [[ "$missing" == "[]" ]]; then
            mkdir -p "$PROJECT_ROOT/evidence/command-outputs"
            printf '%s\n' "$rules" > "$PROJECT_ROOT/evidence/command-outputs/web-sg.json"
            success "Verified $SG_ID inbound TCP 80 public, TCP 22 workstation IPv4 /32 only."
            return
        fi
        sleep 2
    done
    fail "Inbound rules not confirmed."
}

# Keep the private key outside the repository. Never replace an existing key.
prepare_key() {
    local keys public
    KEY_FILE="$HOME/.ssh/$KEY_NAME"
    mkdir -p "$HOME/.ssh"
    keys=$(ec2 describe-key-pairs --filters "Name=key-name,Values=$KEY_NAME" --include-public-key)
    if [[ $(value '.KeyPairs|length' <<< "$keys") == 0 ]]; then
        [[ ! -e "$STATE_DIR/key-id" ]] || fail "Saved key pair missing."
        if [[ ! -e "$KEY_FILE" && ! -e "$KEY_FILE.pub" ]]; then
            ssh-keygen -t ed25519 -f "$KEY_FILE" -C "$KEY_NAME" -N ''
        fi
        [[ -s "$KEY_FILE" && -s "$KEY_FILE.pub" ]] || fail "Incomplete local key pair."
        public=$(base64 < "$KEY_FILE.pub" | tr -d '\r\n')
        ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "$public" \
            --cli-binary-format base64 --tag-specifications \
            "ResourceType=key-pair,Tags=[{Key=Project,Value=$PROJECT_NAME},{Key=Owner,Value=$PROJECT_OWNER}]" >/dev/null
        keys=$(ec2 describe-key-pairs --key-names "$KEY_NAME" --include-public-key)
    fi
    [[ -s "$KEY_FILE" ]] || fail "Local private key missing: $KEY_FILE"
    chmod 600 "$KEY_FILE"
    public=$(ssh-keygen -y -f "$KEY_FILE" | awk '{print $2}' | tr -d '\r')
    jq -e --arg pub "$public" --arg p "$PROJECT_NAME" '
        .KeyPairs[0] | (.PublicKey|split(" ")[1])==$pub and
        any(.Tags[]; .Key=="Project" and .Value==$p)' <<< "$keys" >/dev/null ||
        fail "EC2 key does not match the project and workstation."
    value '.KeyPairs[0].KeyPairId' <<< "$keys" > "$STATE_DIR/key-id"
}

build_user_data() {
    local page="$PROJECT_ROOT/web/index.html"
    [[ -s "$page" ]] || fail "Missing web/index.html"
    {
        echo '#!/bin/bash'
        echo 'set -eu'
        echo 'dnf install -y nginx'
        echo "base64 -d > /usr/share/nginx/html/index.html <<'HTML_DATA'"
        base64 < "$page" | tr -d '\r'
        echo
        echo HTML_DATA
        echo 'chmod 644 /usr/share/nginx/html/index.html'
        echo 'nginx -t'
        echo 'systemctl enable --now nginx'
    } > "$STATE_DIR/user-data.sh"
    [[ $(wc -c < "$STATE_DIR/user-data.sh") -le 16384 ]] || fail "EC2 user data too large."
}

deploy_web() {
    local instances ami root tags token details ip vol response
    build_user_data
    instances=$(ec2 describe-instances --filters "Name=vpc-id,Values=$VPC_ID" \
        "Name=tag:Project,Values=$PROJECT_NAME" "Name=tag:Name,Values=$INSTANCE_NAME" \
        "Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down" \
        --query 'Reservations[].Instances[]')
    case "$(value 'length' <<< "$instances")" in
        0)
            [[ ! -e "$STATE_DIR/instance-id" ]] || fail "Recorded instance missing. Check tags and state."
            prepare_key
            if [[ ! -s "$STATE_DIR/launch-ami" ]]; then
                ami=$(get_ami)
                printf '%s\n' "$ami" > "$STATE_DIR/launch-ami"
            fi
            ami=$(<"$STATE_DIR/launch-ami")
            root=$(ec2 describe-images --image-ids "$ami" --owners amazon | value '.Images[0].RootDeviceName')
            tags="[{Key=Name,Value=$INSTANCE_NAME},{Key=Project,Value=$PROJECT_NAME},{Key=Owner,Value=$PROJECT_OWNER},{Key=Environment,Value=$ENVIRONMENT}]"
            token="web-$VPC_ID-$PUBLIC_SUBNET_ID"
            info "Launching $INSTANCE_NAME using $ami."
            INSTANCE_ID=$(ec2 run-instances --count 1 --client-token "$token" \
                --image-id "$ami" --instance-type "$INSTANCE_TYPE" --key-name "$KEY_NAME" \
                --subnet-id "$PUBLIC_SUBNET_ID" --security-group-ids "$SG_ID" \
                --associate-public-ip-address --metadata-options HttpTokens=required,HttpEndpoint=enabled,HttpPutResponseHopLimit=1 \
                --block-device-mappings "DeviceName=$root,Ebs={VolumeSize=$ROOT_VOLUME_SIZE,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true}" \
                --tag-specifications "ResourceType=instance,Tags=$tags" "ResourceType=volume,Tags=$tags" \
                --user-data "file://$STATE_DIR/user-data.sh" | value '.Instances[0].InstanceId')
            ;;
        1)
            INSTANCE_ID=$(value '.[0].InstanceId' <<< "$instances")
            [[ ! -e "$STATE_DIR/instance-id" || "$(<"$STATE_DIR/instance-id")" == "$INSTANCE_ID" ]] ||
                fail "Instance ID mismatch."
            jq -e '.[0].State.Name | .=="running" or .=="pending"' <<< "$instances" >/dev/null ||
                fail "Existing instance is not running. Review its state."
            [[ -s "$STATE_DIR/key-id" ]] || fail "Missing project key record."
            prepare_key
            info "Reusing $INSTANCE_ID. User data runs at first boot."
            ;;
        *) fail "Multiple web instances detected." ;;
    esac
    [[ "$INSTANCE_ID" =~ ^i-[a-f0-9]+$ ]] || fail "Invalid instance ID."
    printf '%s\n' "$INSTANCE_ID" > "$STATE_DIR/instance-id"
    aws ec2 wait instance-running --instance-ids "$INSTANCE_ID"
    details=$(ec2 describe-instances --instance-ids "$INSTANCE_ID" --query 'Reservations[0].Instances[0]')
    jq -e --arg subnet "$PUBLIC_SUBNET_ID" --arg sg "$SG_ID" --arg key "$KEY_NAME" --arg type "$INSTANCE_TYPE" '
        .SubnetId==$subnet and [.SecurityGroups[].GroupId]==[$sg] and .KeyName==$key and
        .InstanceType==$type and .MetadataOptions.HttpTokens=="required"' <<< "$details" >/dev/null ||
        fail "Unexpected EC2 configuration."
    ip=$(value '.PublicIpAddress' <<< "$details")
    vol=$(value '.RootDeviceName as $root | .BlockDeviceMappings[] | select(.DeviceName==$root) | .Ebs.VolumeId' <<< "$details")
    ec2 describe-volumes --volume-ids "$vol" | jq -e --argjson size "$ROOT_VOLUME_SIZE" '
        .Volumes[0] | .Encrypted and .VolumeType=="gp3" and .Size==$size' >/dev/null ||
        fail "Root volume verification failed."
    printf '%s\n' "$ip" > "$STATE_DIR/public-ip"
    success "EC2 $INSTANCE_ID | IMDSv2 required | encrypted gp3 $vol"
    printf 'URL: http://%s/\nSSH: ssh -i "%s" ec2-user@%s\n' "$ip" "$KEY_FILE" "$ip"
    response="$STATE_DIR/http-response.html"
    for attempt in {1..36}; do
        if curl -fs --max-time 5 "http://$ip/" -o "$response" &&
            cmp -s "$PROJECT_ROOT/web/index.html" "$response"; then
            success "HTTP page matches web/index.html."
            return
        fi
        sleep 5
    done
    fail "Instance running but page not verified. Inspect /var/log/cloud-init-output.log via SSH."
}

main() {
    initialize_project
    verify_account
    [[ "$HTTP_PORT" == 80 && "$SSH_PORT" == 22 ]] || fail "Expected HTTP 80 and SSH 22."
    resolve_ssh_source
    create_vpc
    create_subnet "$PUBLIC_SUBNET_NAME" "$PUBLIC_SUBNET_CIDR" "$PUBLIC_AZ" public-subnet-id
    create_subnet "$PRIVATE_SUBNET_NAME" "$PRIVATE_SUBNET_CIDR" "$PRIVATE_AZ" private-subnet-id
    PUBLIC_SUBNET_ID=$(<"$STATE_DIR/public-subnet-id")
    PRIVATE_SUBNET_ID=$(<"$STATE_DIR/private-subnet-id")
    [[ "$PUBLIC_SUBNET_ID" != "$PRIVATE_SUBNET_ID" ]] || fail "Subnets must differ."
    ec2 modify-subnet-attribute --subnet-id "$PRIVATE_SUBNET_ID" --no-map-public-ip-on-launch
    configure_routing
    configure_web_group
    deploy_web
    printf 'VPC: %s\nGateway: %s\n' "$VPC_ID" "$IGW_ID"
    printf 'Public:  %s -> %s -> %s\n' "$PUBLIC_SUBNET_ID" "$PUBLIC_RT_ID" "$IGW_ID"
    printf 'Private: %s -> %s -> local only\n' "$PRIVATE_SUBNET_ID" "$PRIVATE_RT_ID"
}

main
