# Firewall abstraction layer (ufw)

The SOAR platform must not hold shell credentials on the firewall host. This
small API exposes only three operations — block, unblock, list — behind a token,
so a playbook can contain an IP address without being able to run commands.

## Install

```bash
sudo mkdir -p /opt/soar-blocker
sudo cp blocker.py /opt/soar-blocker/
sudo nano /opt/soar-blocker/blocker.py        # set TOKEN
sudo cp soar-blocker.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now soar-blocker
systemctl status soar-blocker
```

## Restrict access

Port 8099 must never be reachable from the internet:

```bash
sudo ufw allow from 172.16.0.0/12 to any port 8099 proto tcp
sudo ufw allow from <SOAR_SERVER_IP> to any port 8099 proto tcp
```

## Test

```bash
curl "http://127.0.0.1:8099/block?token=<BLOCKER_TOKEN>&ip=185.220.101.1"
sudo ufw status numbered | head
curl "http://127.0.0.1:8099/unblock?token=<BLOCKER_TOKEN>&ip=185.220.101.1"
```

Injection attempt (must be rejected with `invalid ip`):

```bash
curl "http://127.0.0.1:8099/block?token=<BLOCKER_TOKEN>&ip=1.2.3.4;id"
```

## Production note

In the target environment the same playbook node calls the perimeter firewall or
the cloud provider API instead (AWS Security Group revoke/authorize via a
cross-account IAM role with `ec2:AuthorizeSecurityGroupIngress` limited to the
web tier security group). Only the URL and the authentication change; the
playbook logic stays the same.
