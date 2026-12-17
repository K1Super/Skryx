package sqlmap

import (
	"strings"
	"testing"
)

func TestValidateOptionsBlocksDangerousKeys(t *testing.T) {
	err := ValidateOptions(map[string]interface{}{
		"url":      "http://target.test",
		"osShell":  true,
		"fileRead": "/etc/passwd",
	})
	if err == nil {
		t.Fatal("expected dangerous options to be rejected")
	}
	if !strings.Contains(err.Error(), "osShell") || !strings.Contains(err.Error(), "fileRead") {
		t.Fatalf("error should list blocked keys: %v", err)
	}
}

func TestValidateOptionsAllowsSafeOptions(t *testing.T) {
	err := ValidateOptions(map[string]interface{}{
		"url":   "http://target.test",
		"batch": true,
		"level": 2,
	})
	if err != nil {
		t.Fatalf("safe options rejected: %v", err)
	}
}

// 不存在全局放行开关：混入任意安全选项也必须拦截高危项。
func TestValidateOptionsHasNoGlobalBypass(t *testing.T) {
	err := ValidateOptions(map[string]interface{}{
		"url": "http://target.test", "osCmd": "whoami", "level": 1,
	})
	if err == nil {
		t.Fatal("dangerous options must always be rejected")
	}
}
