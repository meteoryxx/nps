package crypt

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"testing"
	"time"
)

func TestTOTPRoundTrip(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if !IsValidTOTPSecret(secret) {
		t.Fatal("secret invalid")
	}
	code, rem, err := GetTOTPCode(secret)
	if err != nil || len(code) != 6 {
		t.Fatal("get code failed", err)
	}
	ok, err := ValidateTOTPCode(secret, code)
	if err != nil || !ok {
		t.Fatal("validate failed", ok, err)
	}
	if rem <= 0 || rem > 30 {
		t.Fatal("remaining out of range", rem)
	}
	// 错误码必须校验失败
	if ok, _ := ValidateTOTPCode(secret, "000000"); ok && code != "000000" {
		t.Fatal("wrong code accepted")
	}
}

func TestParseLoginPayload(t *testing.T) {
	if err := InitRSAKey(); err != nil {
		t.Fatal(err)
	}
	pub, err := GetRSAPublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(pub))
	if block == nil {
		t.Fatal("bad public pem")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub := pubAny.(*rsa.PublicKey)

	payload := map[string]interface{}{
		"password":  "123",
		"nonce":     "testnonce1234567",
		"timestamp": time.Now().UnixMilli(),
	}
	raw, _ := json.Marshal(payload)
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, raw)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := ParseLoginPayload(base64.StdEncoding.EncodeToString(ct))
	if err != nil {
		t.Fatal(err)
	}
	if pl.Password != "123" || pl.Nonce != "testnonce1234567" {
		t.Fatal("payload mismatch", pl)
	}
	if !TimeSkewOk(pl.Timestamp, 300000) {
		t.Fatal("skew check failed")
	}
	// 过期时间戳应被拒绝
	if TimeSkewOk(time.Now().Add(-10*time.Minute).UnixMilli(), 300000) {
		t.Fatal("expired timestamp accepted")
	}
	// 明文密码不能被误解析为加密负载
	if _, err := ParseLoginPayload("plainpass"); err == nil {
		t.Fatal("plaintext should not parse as payload")
	}
	fmt.Println("ParseLoginPayload & TOTP tests passed")
}
