package scan

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"skryx/scanner/models"
)

// TestRunLoginStepsSharesSession 验证 Cookie 传递、变量提取与最终断言。
func TestRunLoginStepsSharesSession(t *testing.T) {
	var preCookieSent, csrfSent bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			http.SetCookie(w, &http.Cookie{Name: "pre", Value: "1", Path: "/"})
			_, _ = io.WriteString(w, `<input name="csrf" value="tok123">`)
		case "/session":
			if cookie, err := r.Cookie("pre"); err == nil && cookie.Value == "1" {
				preCookieSent = true
			}
			_ = r.ParseForm()
			if r.FormValue("csrf") == "tok123" && r.FormValue("user") == "admin" {
				csrfSent = true
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", Path: "/"})
			_, _ = io.WriteString(w, "ok")
		case "/home":
			if cookie, err := r.Cookie("session"); err == nil && cookie.Value == "abc" {
				_, _ = io.WriteString(w, "welcome")
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	cfg := &models.ScanLogin{
		Steps: []models.ScanLoginStep{
			{URL: "/login", Extract: []models.ScanLoginExtract{{Name: "csrf", Regex: `name="csrf" value="([^"]+)"`}}},
			{URL: "/session", Method: "POST", Body: "user=admin&csrf={{csrf}}"},
			{URL: "/home"},
		},
		SuccessStatus:   200,
		SuccessContains: "welcome",
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	headers, err := runLoginSteps(context.Background(), &http.Client{Jar: jar}, server.URL, cfg)
	if err != nil {
		t.Fatalf("runLoginSteps: %v", err)
	}
	if !preCookieSent || !csrfSent {
		t.Fatalf("session not shared: pre=%v csrf=%v", preCookieSent, csrfSent)
	}
	if headers["Cookie"] != "pre=1; session=abc" {
		t.Fatalf("cookie header = %q", headers["Cookie"])
	}
}

// TestRunLoginStepsRejectsCrossOrigin 验证绝对 URL 与重定向不能离开授权主机。
func TestRunLoginStepsRejectsCrossOrigin(t *testing.T) {
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "http://evil.test/", http.StatusFound)
	}))
	defer server.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	if _, err := runLoginSteps(context.Background(), client, server.URL, &models.ScanLogin{
		Steps: []models.ScanLoginStep{{URL: "http://evil.test/login"}},
	}); err == nil {
		t.Fatal("cross-origin login step must be rejected")
	}
	if hits != 0 {
		t.Fatalf("cross-origin step reached target: %d", hits)
	}

	if _, err := runLoginSteps(context.Background(), client, server.URL, &models.ScanLogin{
		Steps: []models.ScanLoginStep{{URL: "/login"}},
	}); err == nil || !strings.Contains(err.Error(), "重定向") {
		t.Fatalf("cross-origin redirect err = %v", err)
	}
}

// TestRunLoginStepsAssertion 验证成功标识不匹配时登录失败。
func TestRunLoginStepsAssertion(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "invalid credentials")
	}))
	defer server.Close()

	jar, _ := cookiejar.New(nil)
	_, err := runLoginSteps(context.Background(), &http.Client{Jar: jar}, server.URL, &models.ScanLogin{
		Steps:           []models.ScanLoginStep{{URL: "/login", Method: "POST", Body: "user=x"}},
		SuccessContains: "welcome",
	})
	if err == nil || !strings.Contains(err.Error(), "成功标识") {
		t.Fatalf("err = %v", err)
	}
}

// TestParseScanLoginValidation 验证配置白名单校验与未知字段拒绝。
func TestParseScanLoginValidation(t *testing.T) {
	if cfg, err := parseScanLogin(nil); err != nil || cfg != nil {
		t.Fatalf("nil login = %#v, %v", cfg, err)
	}
	if cfg, err := parseScanLogin(map[string]interface{}{"steps": []interface{}{}}); err != nil || cfg != nil {
		t.Fatalf("empty login = %#v, %v", cfg, err)
	}

	valid := map[string]interface{}{
		"success_status": float64(200),
		"steps": []interface{}{
			map[string]interface{}{"url": "/login", "method": "GET"},
			map[string]interface{}{
				"url": "/session", "method": "POST", "body": "user=admin",
				"extract": []interface{}{map[string]interface{}{"name": "csrf", "regex": `token=([a-z]+)`}},
			},
		},
	}
	cfg, err := parseScanLogin(valid)
	if err != nil {
		t.Fatalf("valid login: %v", err)
	}
	if len(cfg.Steps) != 2 || cfg.Steps[1].Method != "POST" {
		t.Fatalf("cfg = %#v", cfg)
	}

	cases := []struct {
		name string
		raw  interface{}
	}{
		{"unknown field", map[string]interface{}{"steps": []interface{}{map[string]interface{}{"url": "/login", "script": "x"}}}},
		{"too many steps", map[string]interface{}{"steps": makeSteps(11)}},
		{"get with body", map[string]interface{}{"steps": []interface{}{map[string]interface{}{"url": "/login", "body": "x"}}}},
		{"bad method", map[string]interface{}{"steps": []interface{}{map[string]interface{}{"url": "/login", "method": "DELETE"}}}},
		{"bad regex", map[string]interface{}{"steps": []interface{}{map[string]interface{}{
			"url": "/login", "extract": []interface{}{map[string]interface{}{"name": "x", "regex": "("}},
		}}}},
		{"cross origin absolute", map[string]interface{}{"steps": []interface{}{map[string]interface{}{"url": "ftp://example.test/login"}}}},
		{"forbidden header", map[string]interface{}{"steps": []interface{}{map[string]interface{}{
			"url": "/login", "headers": map[string]interface{}{"Host": "evil.test"},
		}}}},
	}
	for _, item := range cases {
		if _, err := parseScanLogin(item.raw); err == nil {
			t.Fatalf("%s must be rejected", item.name)
		}
	}
}

func makeSteps(count int) []interface{} {
	steps := make([]interface{}, 0, count)
	for index := 0; index < count; index++ {
		steps = append(steps, map[string]interface{}{"url": "/login"})
	}
	return steps
}

// TestRunLoginRequiresProxy 验证生产路径缺少出站代理时拒绝执行。
func TestRunLoginRequiresProxy(t *testing.T) {
	_, err := runLogin(context.Background(), "http://target.test", &models.ScanLogin{
		Steps: []models.ScanLoginStep{{URL: "/login"}},
	}, "", 10)
	if err == nil || !strings.Contains(err.Error(), "出站代理") {
		t.Fatalf("err = %v", err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected timeout: %v", err)
	}
}
