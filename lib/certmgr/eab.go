package certmgr

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"

	"golang.org/x/crypto/acme"
)

// ensureACMEAccountAdvanced 注册/确认 ACME 账户。
// 配置了 EAB（外部账户绑定）时按 RFC 8555 携带 externalAccountBinding 注册，
// 用于 ZeroSSL / Google Trust Services 等要求 EAB 的 CA。
func (m *Manager) ensureACMEAccountAdvanced(ctx context.Context, client *acme.Client, email string, st Settings) error {
	eabKID := strings.TrimSpace(st.EABKID)
	eabKey := strings.TrimSpace(st.EABHMACKey)
	if eabKID == "" || eabKey == "" {
		return ensureACMEAccount(ctx, client, email)
	}
	accountURL, err := registerWithEAB(ctx, client, email, eabKID, eabKey)
	if err != nil {
		// 旧账户再次注册时部分 CA 会返回 accountAlreadyExists，回退到普通注册
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "already") || strings.Contains(low, "existing") {
			if e2 := ensureACMEAccount(ctx, client, email); e2 == nil {
				return nil
			}
		}
		return err
	}
	client.KID = acme.KeyID(accountURL)
	return nil
}

func fetchACMENonce(ctx context.Context, client *acme.Client, url string) (string, error) {
	hc := client.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	if url == "" {
		return "", errors.New("ACME 目录缺少 newNonce 地址")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "nps-certmgr/1.0")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("获取 ACME nonce 失败: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", fmt.Errorf("ACME 服务器未返回 Replay-Nonce（HTTP %d）", resp.StatusCode)
	}
	return nonce, nil
}

func b64u(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func mustJSONString(v interface{}) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func padBigInt(x *big.Int, size int) []byte {
	out := make([]byte, size)
	if x == nil {
		return out
	}
	b := x.Bytes()
	if len(b) > size {
		b = b[len(b)-size:]
	}
	copy(out[size-len(b):], b)
	return out
}

func signES256(key *ecdsa.PrivateKey, signingInput string) ([]byte, error) {
	h := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig, nil
}

func decodeEABKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty key")
	}
	candidates := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	var lastErr error
	for _, enc := range candidates {
		b, err := enc.DecodeString(raw)
		if err == nil && len(b) > 0 {
			return b, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("invalid base64")
	}
	return nil, lastErr
}

// registerWithEAB 携带 externalAccountBinding 注册 ACME 账户，返回账户 URL（KID）。
func registerWithEAB(ctx context.Context, client *acme.Client, email, eabKID, eabKey string) (string, error) {
	key, ok := client.Key.(*ecdsa.PrivateKey)
	if !ok || key == nil {
		return "", errors.New("EAB 注册仅支持 ECDSA 账户密钥")
	}
	if key.Curve.Params().BitSize != 256 {
		return "", errors.New("EAB 注册仅支持 P-256 账户密钥")
	}
	dir, err := client.Discover(ctx)
	if err != nil {
		return "", fmt.Errorf("读取 ACME 目录失败: %v", err)
	}
	if dir.RegURL == "" {
		return "", errors.New("ACME 目录缺少 newAccount 地址")
	}
	nonce, err := fetchACMENonce(ctx, client, dir.NonceURL)
	if err != nil {
		return "", err
	}
	// 账户公钥 JWK
	jwk := map[string]string{
		"crv": "P-256",
		"kty": "EC",
		"x":   b64u(padBigInt(key.PublicKey.X, 32)),
		"y":   b64u(padBigInt(key.PublicKey.Y, 32)),
	}
	// 外部账户绑定 JWS
	eabProtected := b64u([]byte(mustJSONString(map[string]string{
		"alg": "HS256",
		"kid": eabKID,
		"url": dir.RegURL,
	})))
	eabPayload := b64u([]byte(mustJSONString(jwk)))
	hmacKey, err := decodeEABKey(eabKey)
	if err != nil {
		return "", fmt.Errorf("EAB HMAC Key 不是有效的 Base64: %v", err)
	}
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write([]byte(eabProtected + "." + eabPayload))
	eabSig := b64u(mac.Sum(nil))

	payloadObj := map[string]interface{}{
		"termsOfServiceAgreed": true,
		"externalAccountBinding": map[string]string{
			"protected": eabProtected,
			"payload":   eabPayload,
			"signature": eabSig,
		},
	}
	if email = strings.TrimSpace(email); email != "" {
		payloadObj["contact"] = []string{"mailto:" + email}
	}
	payload := b64u([]byte(mustJSONString(payloadObj)))
	protected := b64u([]byte(mustJSONString(map[string]interface{}{
		"alg":   "ES256",
		"jwk":   jwk,
		"nonce": nonce,
		"url":   dir.RegURL,
	})))
	sig, err := signES256(key, protected+"."+payload)
	if err != nil {
		return "", err
	}
	reqBody := mustJSONString(map[string]string{
		"protected": protected,
		"payload":   payload,
		"signature": b64u(sig),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dir.RegURL, bytes.NewReader([]byte(reqBody)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	req.Header.Set("User-Agent", "nps-certmgr/1.0")
	hc := client.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("提交 EAB 账户注册失败: %v", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		loc := resp.Header.Get("Location")
		if loc == "" {
			return "", errors.New("ACME 服务器未返回账户地址（Location）")
		}
		return loc, nil
	}
	return "", fmt.Errorf("EAB 账户注册失败（HTTP %d）: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
}
