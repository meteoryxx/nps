package crypt

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// LoginPayload 前端 RSA 加密登录负载
type LoginPayload struct {
	Password  string `json:"password"`
	Nonce     string `json:"nonce"`
	Timestamp int64  `json:"timestamp"`
}

var (
	rsaMu        sync.RWMutex
	rsaKey       *rsa.PrivateKey
	rsaPublicKey string // PEM 格式公钥缓存
	rsaKeyLoaded bool
	rsaKeyPath   string
)

// SetRsaKeyPath 设置 RSA 私钥路径（须在 InitRSAKey 之前调用）
func SetRsaKeyPath(path string) {
	rsaMu.Lock()
	rsaKeyPath = path
	rsaMu.Unlock()
}

// RsaKeyPath 返回 RSA 私钥保存路径
func RsaKeyPath() string {
	rsaMu.RLock()
	defer rsaMu.RUnlock()
	if rsaKeyPath != "" {
		return rsaKeyPath
	}
	return filepath.Join("conf", "web_rsa.key")
}

// InitRSAKey 加载或生成 RSA 密钥对，重复调用安全
func InitRSAKey() error {
	rsaMu.Lock()
	defer rsaMu.Unlock()
	if rsaKeyLoaded {
		return nil
	}
	// 已持锁，直接读变量，避免重入死锁
	path := rsaKeyPath
	if path == "" {
		path = filepath.Join("conf", "web_rsa.key")
	}
	if data, err := os.ReadFile(path); err == nil && len(data) > 0 {
		if key, err := parsePrivateKeyPEM(data); err == nil {
			rsaKey = key
			rsaPublicKey = publicKeyPEM(&key.PublicKey)
			rsaKeyLoaded = true
			return nil
		}
	}
	// 生成 2048 位密钥并落盘，保证重启后公钥不变（浏览器缓存不受影响）
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate rsa key: %w", err)
	}
	rsaKey = key
	rsaPublicKey = publicKeyPEM(&key.PublicKey)
	rsaKeyLoaded = true

	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	if err := os.WriteFile(path, privPEM, 0o600); err != nil {
		// 落盘失败只影响重启后公钥变化，不影响本次运行
		return nil
	}
	return nil
}

func parsePrivateKeyPEM(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid pem block")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an rsa private key")
	}
	return rk, nil
}

func publicKeyPEM(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// GetRSAPublicKeyPEM 返回 PEM 公钥，供前端 JSEncrypt 使用
func GetRSAPublicKeyPEM() (string, error) {
	if err := InitRSAKey(); err != nil {
		return "", err
	}
	rsaMu.RLock()
	defer rsaMu.RUnlock()
	if rsaPublicKey == "" {
		return "", errors.New("rsa public key not available")
	}
	return rsaPublicKey, nil
}

// RsaDecrypt 使用内置私钥解密（PKCS#1 v1.5，兼容 JSEncrypt）
func RsaDecrypt(ciphertext []byte) ([]byte, error) {
	if err := InitRSAKey(); err != nil {
		return nil, err
	}
	rsaMu.RLock()
	key := rsaKey
	rsaMu.RUnlock()
	if key == nil {
		return nil, errors.New("rsa key not initialized")
	}
	return rsa.DecryptPKCS1v15(rand.Reader, key, ciphertext)
}

// ParseLoginPayload 解析前端加密登录负载：
// base64( RSA-PKCS1v15( JSON{"password","nonce","timestamp"} ) )
func ParseLoginPayload(raw string) (*LoginPayload, error) {
	if raw == "" {
		return nil, errors.New("empty payload")
	}
	ct, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		// 兼容 URL safe base64
		ct, err = base64.URLEncoding.DecodeString(raw)
		if err != nil {
			return nil, errors.New("payload is not base64 encoded")
		}
	}
	pt, err := RsaDecrypt(ct)
	if err != nil {
		return nil, errors.New("payload decrypt failed")
	}
	var pl LoginPayload
	if err := json.Unmarshal(pt, &pl); err != nil {
		return nil, errors.New("payload is not valid json")
	}
	if pl.Password == "" {
		return nil, errors.New("payload missing password")
	}
	return &pl, nil
}

// HashPassword 用于本机存储的密码摘要（不用于传输）
func HashPassword(s string) string {
	sum := sha256.Sum256([]byte(s))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// TimeSkewOk 校验负载时间戳偏差（毫秒）
func TimeSkewOk(ts int64, maxSkewMs int64) bool {
	now := time.Now().UnixMilli()
	return ts >= now-maxSkewMs && ts <= now+maxSkewMs
}
