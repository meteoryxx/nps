#!/bin/bash
# 验证：多次 nonce 失配不误封 IP，之后仍可正常登录
BASE="http://127.0.0.1:8090"
CK=/tmp/r_ck.txt
curl -s -c "$CK" "$BASE/login/meteor" -o /dev/null
for i in 1 2 3; do
    R=$(curl -s -b "$CK" -X POST "$BASE/login/verify" \
        --data-urlencode "username=admin" \
        --data-urlencode "password=FAKE_RSA_PAYLOAD_xxx")
    echo "mismatch-$i: $R"
    sleep 1
done
echo "--- normal RSA login ---"
python3 "/mnt/d/工作文件夹/开发/nps/nps/docs/test_rsa_login.py" 2>&1 | grep -A1 "encrypted login"
echo "--- plain login after mismatches (ban check) ---"
sleep 1
curl -s -X POST "$BASE/login/verify" -d "username=admin&password=123"
echo
