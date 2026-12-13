package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// 口令使用 PBKDF2-HMAC-SHA256 加盐派生。迭代次数按 OWASP 对 PBKDF2-SHA256 的推荐下限取值，
// 算法与参数随哈希一同存入数据库，便于后续升级迭代次数而不破坏旧口令校验。
const (
	passwordAlgorithm   = "pbkdf2-sha256"
	passwordIterations  = 600000
	passwordSaltBytes   = 16
	passwordKeyBytes    = 32
	minPasswordRunes    = 12
	maxPasswordRunes    = 128
	maxPasswordHashIter = 5000000
)

var (
	ErrWeakPassword    = fmt.Errorf("密码长度需为 %d-%d 个字符", minPasswordRunes, maxPasswordRunes)
	usernamePattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$`)
	ErrInvalidUsername = errors.New("用户名需为 3-32 位字母、数字、点、下划线或短横线，且以字母或数字开头")
)

// ValidatePassword 校验口令强度。只约束长度与空白，不引入字符类别组合规则，
// 避免逼迫用户产生可预测的替换模式。
func ValidatePassword(password string) error {
	length := utf8.RuneCountInString(password)
	if length < minPasswordRunes || length > maxPasswordRunes || strings.TrimSpace(password) == "" {
		return ErrWeakPassword
	}
	return nil
}

// ValidateUsername 校验管理员用户名格式。
func ValidateUsername(username string) error {
	if !usernamePattern.MatchString(username) {
		return ErrInvalidUsername
	}
	return nil
}

// HashPassword 生成自描述的口令哈希：算法$迭代次数$盐$派生值。
func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, passwordSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("生成口令盐失败: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, passwordKeyBytes)
	if err != nil {
		return "", fmt.Errorf("派生口令哈希失败: %w", err)
	}
	return fmt.Sprintf("%s$%d$%s$%s", passwordAlgorithm, passwordIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword 以常量时间比较口令派生值。
func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != passwordAlgorithm {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 1 || iterations > maxPasswordHashIter {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// dummyVerify 在用户不存在时消耗与真实校验相当的时间，降低用户名枚举的时序差异。
func dummyVerify(password string) {
	_, _ = pbkdf2.Key(sha256.New, password, []byte("skryx-dummy-salt"), passwordIterations, passwordKeyBytes)
}
