package service

import "testing"

func TestParseMode(t *testing.T) {
	for _, mode := range []string{ModeServe, ModeShield} {
		parsed, err := ParseMode(mode)
		if err != nil || parsed != mode {
			t.Fatalf("ParseMode(%q) = %q, %v", mode, parsed, err)
		}
	}
	for _, value := range []string{"", "all", "dashboard", "SERVE"} {
		if _, err := ParseMode(value); err == nil {
			t.Fatalf("ParseMode(%q) 应拒绝", value)
		}
	}
}

func TestDescriptionAndDisplayName(t *testing.T) {
	if Description(ModeServe) == "" || Description(ModeShield) == "" {
		t.Fatal("服务描述不能为空")
	}
	if Description(ModeServe) == Description(ModeShield) {
		t.Fatal("控制面与数据面描述必须区分")
	}
	if DisplayName(ModeServe) != "Skryx Control Plane" || DisplayName(ModeShield) != "Skryx Shield Data Plane" {
		t.Fatalf("display names = %q / %q", DisplayName(ModeServe), DisplayName(ModeShield))
	}
}
