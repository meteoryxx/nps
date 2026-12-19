package crypt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
)

// TotpLen TOTP 验证码长度
const TotpLen = 6

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret 生成新的 Base32 编码 TOTP 密钥
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 10)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return strings.ToUpper(b32.EncodeToString(buf)), nil
}

func totpAt(key []byte, counter int64) int {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(buf)
	hash := mac.Sum(nil)
	offset := hash[len(hash)-1] & 0x0F
	val := (int(hash[offset])&0x7F)<<24 |
		(int(hash[offset+1])&0xFF)<<16 |
		(int(hash[offset+2])&0xFF)<<8 |
		(int(hash[offset+3]) & 0xFF)
	return val % 1000000
}

// ValidateTOTPCode 校验 TOTP 验证码（允许前后一个时间窗口的偏移）
func ValidateTOTPCode(secret, code string) (bool, error) {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return false, err
	}
	pass, err := strconv.Atoi(code)
	if err != nil {
		return false, err
	}
	now := time.Now().UTC().Unix() / 30
	for i := -1; i <= 1; i++ {
		if totpAt(key, now+int64(i)) == pass {
			return true, nil
		}
	}
	return false, nil
}

// GetTOTPCode 获取当前的 TOTP 验证码与剩余秒数
func GetTOTPCode(secret string) (string, int64, error) {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return "", 0, err
	}
	now := time.Now().UTC().Unix()
	code := fmt.Sprintf("%06d", totpAt(key, now/30))
	remaining := 30 - (now % 30)
	return code, remaining, nil
}

// IsValidTOTPSecret 判断密钥是否为合法的 TOTP Base32 密钥
func IsValidTOTPSecret(secret string) bool {
	if secret == "" {
		return false
	}
	if _, err := b32.DecodeString(strings.ToUpper(secret)); err != nil {
		return false
	}
	if _, _, err := GetTOTPCode(secret); err != nil {
		return false
	}
	return true
}

// BuildTotpUri 构造可导入认证器 App 的 otpauth URI
func BuildTotpUri(issuer, accountName, secret string) string {
	if issuer == "" {
		encodedLabel := url.QueryEscape(accountName)
		return fmt.Sprintf("otpauth://totp/%s?secret=%s", encodedLabel, secret)
	}
	label := fmt.Sprintf("%s:%s", issuer, accountName)
	encodedLabel := url.QueryEscape(label)
	encodedIssuer := url.QueryEscape(issuer)
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s", encodedLabel, secret, encodedIssuer)
}

// PrintTOTPSecret 生成新密钥并在控制台打印（含 ASCII 二维码）
func PrintTOTPSecret() {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		fmt.Printf("Failed to generate 2FA secret: %v\n", err)
		return
	}
	fmt.Printf("Your new 2FA secret is: %s\nPlease add this secret to your nps.conf configuration file (totp_secret).\n", secret)
	totpUrl := BuildTotpUri("nps", "admin", secret)
	qr, err := qrcode.New(totpUrl, qrcode.Medium)
	if err != nil {
		fmt.Printf("otpauth uri: %s\n", totpUrl)
		return
	}
	ascii := qr.ToString(false)
	fmt.Println(ascii)
}

// PrintTOTPCode 打印指定密钥的实时验证码
func PrintTOTPCode(secret string) {
	code, rem, err := GetTOTPCode(secret)
	if err != nil {
		fmt.Printf("Failed to generate 2FA code: %v\n", err)
		return
	}
	ok, err := ValidateTOTPCode(secret, code)
	if err != nil || !ok {
		fmt.Printf("Failed to validate 2FA code.\n")
		return
	}
	fmt.Printf("Your current 2FA code is: %s\nIt will expire in %d seconds.\n", code, rem)
}
