#!/bin/bash
# TOTP 端到端验证脚本（自动备份/恢复配置）
set -x
cd /tmp/npsrun2/conf || exit 1
cp nps.conf nps.conf.bak
sed -i 's/^totp_secret=.*/totp_secret=JBSWY3DPEHPK3PXP/' nps.conf
grep -q '^totp_secret=' nps.conf || echo 'totp_secret=JBSWY3DPEHPK3PXP' >> nps.conf
grep '^totp_secret' nps.conf || exit 1
export XDG_RUNTIME_DIR=/run/user/$(id -u)
systemctl --user restart nps.service
sleep 6

R1=$(curl -s -X POST http://127.0.0.1:8090/login/verify -d 'username=admin&password=123')
echo "RESULT-no-totp: $R1"

CODE=$(/tmp/nps3 -get2fa=JBSWY3DPEHPK3PXP 2>/dev/null | grep -o '[0-9]\{6\}' | head -1)
echo "CODE: $CODE"
R2=$(curl -s -X POST http://127.0.0.1:8090/login/verify -d "username=admin&password=123$CODE")
echo "RESULT-totp-appended: $R2"

sleep 1
CODE2=$(/tmp/nps3 -get2fa=JBSWY3DPEHPK3PXP 2>/dev/null | grep -o '[0-9]\{6\}' | head -1)
R3=$(curl -s -X POST http://127.0.0.1:8090/login/verify -d "username=admin&password=123&code=$CODE2")
echo "RESULT-totp-field: $R3"

cp nps.conf.bak nps.conf
systemctl --user restart nps.service
sleep 5
echo "restored: $(systemctl --user is-active nps.service)"
