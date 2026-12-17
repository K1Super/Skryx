package loop

import (
	"strings"
	"testing"

	"skryx/scanner/models"
)

// TestDiagnoseAcceptsGeneratedRules 覆盖 CRS 阈值与虚拟补丁两类生成规则的编译。
func TestDiagnoseAcceptsGeneratedRules(t *testing.T) {
	for _, rule := range []string{
		`SecRule REQUEST_URI "@beginsWith /search" "id:990100,phase:1,pass,nolog,msg:'Skryx 阈值提案',tag:'skryx:cwe-89',setvar:tx.inbound_anomaly_score_threshold=3"`,
		`SecRule ARGS:q "@rx (?i)(?:'|%27)(?:\s|\+)*(?:or|and)" "id:990101,phase:2,deny,status:403,log,msg:'Skryx 虚拟补丁',severity:'CRITICAL'"`,
	} {
		diagnosis := Diagnose(rule)
		if !diagnosis.OK || len(diagnosis.Errors) != 0 {
			t.Fatalf("rule should compile: %s\n%#v", rule, diagnosis)
		}
	}
}

// TestDiagnoseRejectsInvalidRules 验证非法变量、重复 ID 与空规则。
func TestDiagnoseRejectsInvalidRules(t *testing.T) {
	invalidVariable := Diagnose(`SecRule NOT_A_COLLECTION:x "@rx a" "id:990200,phase:2,pass"`)
	if invalidVariable.OK || len(invalidVariable.Errors) == 0 {
		t.Fatalf("invalid variable should fail: %#v", invalidVariable)
	}
	if invalidVariable.Errors[0].Line != 1 || invalidVariable.Errors[0].Suggestion == "" {
		t.Fatalf("diagnostic should carry line and suggestion: %#v", invalidVariable.Errors[0])
	}

	duplicate := Diagnose(strings.Join([]string{
		`SecRule ARGS:q "@rx a" "id:990201,phase:2,pass"`,
		`SecRule ARGS:q "@rx b" "id:990201,phase:2,pass"`,
	}, "\n"))
	if duplicate.OK || !hasCode(duplicate, "duplicate_rule_id") {
		t.Fatalf("duplicate id should fail: %#v", duplicate)
	}

	empty := Diagnose("  \n # comment")
	if empty.OK || !hasCode(empty, "empty_rule") && !hasCode(empty, "no_rule") {
		t.Fatalf("empty rule should fail: %#v", empty)
	}
}

// TestDiagnoseFlagsOversizedRegex 验证超长正则与过多规则被拒绝。
func TestDiagnoseFlagsOversizedRegex(t *testing.T) {
	longPattern := strings.Repeat("a", maxRegexBytes+1)
	diagnosis := Diagnose(`SecRule ARGS:q "@rx ` + longPattern + `" "id:990202,phase:2,pass"`)
	if diagnosis.OK || !hasCode(diagnosis, "regex_too_long") {
		t.Fatalf("oversized regex should fail: %#v", diagnosis)
	}

	var lines []string
	for index := 0; index < maxRuleCount+1; index++ {
		lines = append(lines, strings.ReplaceAll(
			`SecRule ARGS:q "@rx a" "id:990300,phase:2,pass"`, "990300", "99030"+string(rune('0'+index))))
	}
	tooMany := Diagnose(strings.Join(lines, "\n"))
	if tooMany.OK || !hasCode(tooMany, "too_many_rules") {
		t.Fatalf("too many rules should fail: %#v", tooMany)
	}
}

func hasCode(diagnosis models.ProposalDiagnosis, code string) bool {
	for _, item := range diagnosis.Errors {
		if item.Code == code {
			return true
		}
	}
	return false
}
