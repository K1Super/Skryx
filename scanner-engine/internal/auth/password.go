package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// 口令使用 Argon2id 加盐派生，参数随哈希一并存储，便于后续提高强度而不破坏旧口令校验。
// 64 MiB / 3 轮 / 单通道高于常见最低建议，在单管理员、本地部署场景下把单次校验控制在
// 数百毫秒内，同时抬高离线爆破成本；校验端对参数设上限，避免被篡改的哈希耗尽内存。
const (
	passwordAlgorithm   = "argon2id"
	argonVersion        = argon2.Version
	argonMemoryKiB      = 64 * 1024
	argonIterations     = 3
	argonParallelism    = 1
	argonSaltBytes      = 16
	argonKeyBytes       = 32
	minPasswordRunes    = 12
	maxPasswordRunes    = 128
	maxVerifyMemoryKiB  = 256 * 1024
	maxVerifyIterations = 10
	maxVerifyParallel   = 16
	minVerifySaltBytes  = 8
	maxVerifySaltBytes  = 64
	minVerifyKeyBytes   = 16
	maxVerifyKeyBytes   = 64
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

// HashPassword 生成标准 PHC 字符串：$argon2id$v=19$m=..,t=..,p=..$盐$派生值。
func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, argonSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("生成口令盐失败: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argonIterations, argonMemoryKiB, argonParallelism, argonKeyBytes)
	return fmt.Sprintf("$%s$v=%d$m=%d,t=%d,p=%d$%s$%s",
		passwordAlgorithm, argonVersion, argonMemoryKiB, argonIterations, argonParallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword 解析 PHC 参数并以常量时间比较派生值。参数越界视为无效哈希，
// 防止被篡改的记录在校验时申请超大内存或触发超长计算。
func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(strings.TrimPrefix(encoded, "$"), "$")
	if len(parts) != 5 || parts[0] != passwordAlgorithm {
		return false
	}

	version, ok := numericParam(parts[1], "v=")
	if !ok || version != argonVersion {
		return false
	}

	segments := strings.Split(parts[2], ",")
	if len(segments) != 3 {
		return false
	}
	memory, okMemory := numericParam(segments[0], "m=")
	iterations, okIterations := numericParam(segments[1], "t=")
	parallelism, okParallelism := numericParam(segments[2], "p=")
	if !okMemory || !okIterations || !okParallelism {
		return false
	}
	if memory < 8*1024 || memory > maxVerifyMemoryKiB {
		return false
	}
	if iterations < 1 || iterations > maxVerifyIterations {
		return false
	}
	if parallelism < 1 || parallelism > maxVerifyParallel || memory < 8*parallelism {
		return false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < minVerifySaltBytes || len(salt) > maxVerifySaltBytes {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expected) < minVerifyKeyBytes || len(expected) > maxVerifyKeyBytes {
		return false
	}

	actual := argon2.IDKey([]byte(password), salt,
		uint32(iterations), uint32(memory), uint8(parallelism), uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// dummyVerify 在用户不存在时消耗与真实校验相当的内存与时间，降低用户名枚举的时序差异。
func dummyVerify(password string) {
	_ = argon2.IDKey([]byte(password), []byte("skryx-dummy-salt"),
		argonIterations, argonMemoryKiB, argonParallelism, argonKeyBytes)
}

func numericParam(raw, prefix string) (int, bool) {
	if !strings.HasPrefix(raw, prefix) {
		return 0, false
	}
	value, err := strconv.Atoi(raw[len(prefix):])
	if err != nil || value <= 0 {
		return 0, false
	}
	return value, true
}
