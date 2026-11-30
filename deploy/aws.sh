#!/usr/bin/env bash
# Run sherlog on a small EC2 box and reach the dashboard through an SSH tunnel.
#   deploy/aws.sh up       create a security group (SSH from your IP only) + one instance
#   deploy/aws.sh push     copy the project, install, generate data, start the dashboard
#   deploy/aws.sh tunnel   forward localhost:8765 -> the instance's 127.0.0.1:8765
#   deploy/aws.sh ssh      shell on the instance
#   deploy/aws.sh down     terminate the instance and delete the security group
# Needs: aws cli (configured), an existing EC2 key pair. Costs money while it runs.
set -euo pipefail

KEY_NAME="${KEY_NAME:?set KEY_NAME to an existing EC2 key pair name}"
KEY_FILE="${KEY_FILE:-$HOME/.ssh/$KEY_NAME.pem}"
REGION="${AWS_REGION:-us-east-1}"
TYPE="${INSTANCE_TYPE:-t3.medium}"
NAME=sherlog-demo
STATE=deploy/.aws-state
export AWS_DEFAULT_REGION="$REGION"

ip_of() { aws ec2 describe-instances --instance-ids "$1" \
  --query 'Reservations[0].Instances[0].PublicIpAddress' --output text; }
load() { [[ -f $STATE ]] || { echo "no $STATE; run up first" >&2; exit 1; }; source "$STATE"; }
remote() { ssh -i "$KEY_FILE" -o StrictHostKeyChecking=accept-new "ubuntu@$IP" "$@"; }

case "${1:-}" in
up)
  MYIP=$(curl -fsS https://checkip.amazonaws.com)
  VPC=$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
  SG=$(aws ec2 create-security-group --group-name "$NAME-$(date +%s)" --vpc-id "$VPC" \
       --description "sherlog demo: ssh from one IP" --query GroupId --output text)
  aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 22 --cidr "$MYIP/32" >/dev/null
  AMI=$(aws ssm get-parameter --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
        --query Parameter.Value --output text)
  ID=$(aws ec2 run-instances --image-id "$AMI" --instance-type "$TYPE" --key-name "$KEY_NAME" \
       --security-group-ids "$SG" --metadata-options HttpTokens=required \
       --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=20,VolumeType=gp3}' \
       --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME}]" \
       --user-data '#!/bin/bash
apt-get update -y && apt-get install -y python3-venv make rsync' \
       --query 'Instances[0].InstanceId' --output text)
  aws ec2 wait instance-running --instance-ids "$ID"
  IP=$(ip_of "$ID")
  printf 'ID=%s\nSG=%s\nIP=%s\n' "$ID" "$SG" "$IP" > "$STATE"
  echo "instance $ID at $IP (ssh only from $MYIP). next: deploy/aws.sh push"
  ;;
push)
  load
  until remote 'command -v make >/dev/null && dpkg -s python3-venv >/dev/null 2>&1'; do
    echo "waiting for cloud-init..."; sleep 10; done
  rsync -az -e "ssh -i $KEY_FILE" --exclude .venv --exclude data --exclude runs --exclude .git \
    --exclude deploy/.aws-state ./ "ubuntu@$IP:sherlog/"
  remote 'cd sherlog && make install data && (pkill -f "sherlog serve" || true) &&
          (nohup .venv/bin/sherlog serve > serve.log 2>&1 < /dev/null &) ; sleep 3; tail -1 serve.log'
  echo "dashboard running on the instance's 127.0.0.1:8765. next: deploy/aws.sh tunnel"
  ;;
tunnel)
  load
  echo "open http://127.0.0.1:8765 (ctrl-c to close)"
  ssh -i "$KEY_FILE" -N -L 8765:127.0.0.1:8765 "ubuntu@$IP"
  ;;
ssh) load; remote ;;
down)
  load
  aws ec2 terminate-instances --instance-ids "$ID" >/dev/null
  aws ec2 wait instance-terminated --instance-ids "$ID"
  aws ec2 delete-security-group --group-id "$SG"
  rm -f "$STATE"
  echo "terminated $ID and deleted $SG"
  ;;
*) sed -n '2,8p' "$0"; exit 2 ;;
esac
