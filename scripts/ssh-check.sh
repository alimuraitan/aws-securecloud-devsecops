#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
initialize_project
state_value() { tr -d '\r' < "$STATE_DIR/$1"; }
[[ $(state_value trail-arn) == "arn:aws:cloudtrail:$AWS_REGION:$ACCOUNT_ID:trail/$TRAIL_NAME" ]] || fail "Account or region mismatch."
sg=$(state_value sg-id)
iid=$(state_value instance-id)
vpc=$(state_value vpc-id)
key="$HOME/.ssh/$KEY_NAME"
[[ -s "$key" ]] || fail "Missing SSH key."
server=$(aws ec2 describe-instances --instance-ids "$iid" \
  --filters "Name=tag:Project,Values=$PROJECT_NAME" --output json |
  jq -er --arg sg "$sg" --arg vpc "$vpc" --arg key "$KEY_NAME" '
  .Reservations[].Instances[] | select(.State.Name=="running" and
  .VpcId==$vpc and .KeyName==$key and [.SecurityGroups[].GroupId]==[$sg]) |
  .PublicIpAddress // empty' | tr -d '\r') || fail "Check instance state, tags, group and IP."
ssh-keygen -F "$server" >/dev/null || fail "Verify the new SSH host fingerprint first."
aws ec2 describe-security-groups --group-ids "$sg" --output json |
  jq -e --arg name "$SG_NAME" --arg project "$PROJECT_NAME" '
  .SecurityGroups[0] | .GroupName==$name and any(.Tags[]; .Key=="Project" and .Value==$project)' \
  >/dev/null || fail "Wrong project security group."
ssh_rule() {
  aws ec2 describe-security-group-rules --filters "Name=group-id,Values=$sg" --output json |
    jq -ec '[.SecurityGroupRules[] | select(.IsEgress==false and
      (.IpProtocol=="-1" or (.IpProtocol=="tcp" and .FromPort<=22 and .ToPort>=22)))] |
      select(length==1) | .[0] | select(.FromPort==22 and .ToPort==22 and
      (.CidrIpv4 // "" | endswith("/32")))' | tr -d '\r'
}
rule=$(ssh_rule) || fail "Expected one dedicated SSH IPv4 /32 rule."
old=$(jq -r .CidrIpv4 <<< "$rule" | tr -d '\r')
current_ip() { curl --noproxy '*' -4fsS --max-time 10 https://checkip.amazonaws.com | tr -d '\r'; }
ip=$(current_ip)
[[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || fail "Invalid IPv4."
jq -en --arg ip "$ip" '$ip|split(".")|all(.[]; tonumber<=255 and (tonumber|tostring)==.)' >/dev/null || fail "Invalid IPv4."
[[ "$(current_ip)" == "$ip" ]] || fail "IP changing too quickly. Use a stable connection."
printf 'SSH source %s -> %s/32\n' "$old" "$ip"
if [[ "$old" != "$ip/32" ]]; then
  patch=$(jq -c --arg src "$ip/32" '[{SecurityGroupRuleId,SecurityGroupRule:
    ({IpProtocol,FromPort,ToPort,CidrIpv4:$src} + (if .Description then {Description} else {} end))}]' <<< "$rule" | tr -d '\r')
  aws ec2 modify-security-group-rules --group-id "$sg" --security-group-rules "$patch" --output json |
    jq -e '.Return==true' >/dev/null
  sleep 3
fi
ssh_rule | jq -e --arg src "$ip/32" '.CidrIpv4==$src' >/dev/null || fail "Recheck the SSH rule."
printf 'SSH verification for %s at %s\n' "$iid" "$server"
ssh -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o ConnectTimeout=12 \
  -i "$key" "ec2-user@$server" '
  set -e
  whoami
  hostname
  grep "^PRETTY_NAME=" /etc/os-release
  systemctl is-active nginx
  nginx -v
  curl -sSI --max-time 8 http://localhost
'
