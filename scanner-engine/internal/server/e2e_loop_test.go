package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"skryx/scanner/internal/app"
	"skryx/scanner/internal/auth"
	"skryx/scanner/internal/loop"
	"skryx/scanner/internal/shield"
	"skryx/scanner/internal/store"
	"skryx/scanner/models"
)

// TestLoopClosureEndToEnd 通过真实 HTTP API 走完闭环：
// 登录 → 创建提案 → 导入样本 → 部署观测 → 两次回放 → 晋级阻断 → 覆盖率统计。
// 站点与发现用 SQL 预置，回放打到本地仿真数据面，不触碰真实服务与外部网络。
func TestLoopClosureEndToEnd(t *testing.T) {
	dsn := newTestDatabaseDSN(t)
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()

	manager, err := auth.New(ctx, auth.Options{
		DSN: dsn, BindHost: "127.0.0.1", SessionTTL: time.Hour,
		MaxAttempts: 5, Lockout: time.Minute,
	}, zap.NewNop())
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	defer manager.Close()

	fakeShield := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Skryx-Replay") != "e2e-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.Contains(r.URL.Query().Get("q"), "'") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fakeShield.Close()

	loopService := loop.New(st)
	loopService.SetReplayTarget(fakeShield.URL, "e2e-token")
	application := &app.App{Loop: loopService, Shield: shield.New(st)}
	handler := New(application, nil, nil, manager, zap.NewNop()).Router()
	const base = "http://127.0.0.1:8082"

	setup := doAuthRequest(t, handler, http.MethodPost, base+"/api/auth/setup",
		`{"username":"admin","password":"Skryx-Strong-Pass-2026"}`, nil)
	if setup.Code != http.StatusCreated {
		t.Fatalf("setup = %d body=%s", setup.Code, setup.Body.String())
	}
	cookies := []*http.Cookie{responseCookie(t, setup)}

	policy, err := st.EnsureDefaultShieldPolicy(ctx, uuid.NewString())
	if err != nil {
		t.Fatalf("default policy: %v", err)
	}
	site := &models.ShieldSite{
		ID: uuid.NewString(), Name: "e2e-site", UpstreamURL: "http://127.0.0.1:8080",
		TLSMode: "off", PolicyID: policy.ID, Mode: "observe", FailMode: "closed", Enabled: true,
	}
	site.Hostnames = []models.ShieldHostname{{
		Hostname: "e2e.test", SiteID: site.ID, VerificationToken: "token",
		VerifiedAt: time.Now(), CreatedAt: time.Now(),
	}}
	if err := st.CreateShieldSite(ctx, site); err != nil {
		t.Fatalf("create site: %v", err)
	}
	// 直接标记域名已验证：回放只接受已验证域名，避免依赖 DNS TXT 验证链路。
	if _, err := pool.Exec(ctx,
		`UPDATE shield.site_hostnames SET verified_at = now(), last_checked_at = now()
		 WHERE site_id = $1`, site.ID); err != nil {
		t.Fatalf("verify hostname: %v", err)
	}

	taskID, findingID := uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx,
		`INSERT INTO scanner.scan_tasks (id, name, target, status)
		 VALUES ($1, 'e2e', 'http://127.0.0.1:8080', 'completed')`, taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO scanner.scan_results
		 (id, task_id, type, category, severity, url, method, parameter, payload, cwe, cwe_id, status, confidence)
		 VALUES ($1, $2, 'sqli', 'injection', 'high', 'http://127.0.0.1:8080/search?q=1',
		         'GET', 'q', $3, 'CWE-89', 'CWE-89', 'confirmed', 'high')`,
		findingID, taskID, "1' OR '1'='1"); err != nil {
		t.Fatalf("insert finding: %v", err)
	}

	createResp := doAuthRequest(t, handler, http.MethodPost, base+"/api/shield/proposals",
		fmt.Sprintf(`{"finding_id":"%s","site_id":"%s"}`, findingID, site.ID), cookies)
	if createResp.Code != http.StatusCreated {
		t.Fatalf("create proposal = %d body=%s", createResp.Code, createResp.Body.String())
	}
	var proposal struct {
		ID        string `json:"id"`
		Status    string `json:"status"`
		Diagnosis struct {
			OK     bool     `json:"ok"`
			Errors []string `json:"errors"`
		} `json:"diagnosis"`
	}
	if err := json.Unmarshal(createResp.Body.Bytes(), &proposal); err != nil {
		t.Fatalf("decode proposal: %v", err)
	}
	if proposal.Status != models.ProposalCompiled || !proposal.Diagnosis.OK {
		t.Fatalf("proposal status=%s diagnosis=%+v", proposal.Status, proposal.Diagnosis)
	}

	samples := make([]map[string]interface{}, 0, 600)
	for index := 0; index < 100; index++ {
		samples = append(samples, map[string]interface{}{
			"kind": "attack", "method": "GET", "cwe": "CWE-89", "source": "e2e",
			"path": "/search?q=1%27%20OR%20%271%27%3D%271&n=" + strconv.Itoa(index),
		})
	}
	for index := 0; index < 500; index++ {
		samples = append(samples, map[string]interface{}{
			"kind": "business", "method": "GET", "source": "e2e",
			"path": "/items?page=" + strconv.Itoa(index%20+1) + "&n=" + strconv.Itoa(index),
		})
	}
	payload, err := json.Marshal(map[string]interface{}{"samples": samples})
	if err != nil {
		t.Fatalf("encode samples: %v", err)
	}
	importResp := doAuthRequest(t, handler, http.MethodPost,
		base+"/api/shield/sites/"+site.ID+"/replay-samples", string(payload), cookies)
	if importResp.Code != http.StatusCreated {
		t.Fatalf("import samples = %d body=%s", importResp.Code, importResp.Body.String())
	}
	var imported struct {
		Inserted int `json:"inserted"`
	}
	if err := json.Unmarshal(importResp.Body.Bytes(), &imported); err != nil || imported.Inserted != 600 {
		t.Fatalf("imported = %#v, err = %v", imported, err)
	}

	deployResp := doAuthRequest(t, handler, http.MethodPost,
		base+"/api/shield/proposals/"+proposal.ID+"/deploy", "", cookies)
	var deployed struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(deployResp.Body.Bytes(), &deployed); err != nil ||
		deployResp.Code != http.StatusOK || deployed.Status != models.ProposalObserve {
		t.Fatalf("deploy = %d status=%s body=%s", deployResp.Code, deployed.Status, deployResp.Body.String())
	}

	for attempt := 0; attempt < 2; attempt++ {
		replayResp := doAuthRequest(t, handler, http.MethodPost,
			base+"/api/shield/proposals/"+proposal.ID+"/replay", "{}", cookies)
		var run struct {
			Status          string `json:"status"`
			AttackTotal     int    `json:"attack_total"`
			AttackBlocked   int    `json:"attack_blocked"`
			BusinessTotal   int    `json:"business_total"`
			BusinessBlocked int    `json:"business_blocked"`
		}
		if err := json.Unmarshal(replayResp.Body.Bytes(), &run); err != nil {
			t.Fatalf("decode replay: %v body=%s", err, replayResp.Body.String())
		}
		if replayResp.Code != http.StatusOK || run.Status != models.LoopReplayPassed ||
			run.AttackTotal != 100 || run.BusinessTotal != 500 {
			t.Fatalf("replay %d = %d status=%s attack=%d/%d business=%d/%d body=%s",
				attempt, replayResp.Code, run.Status, run.AttackBlocked, run.AttackTotal,
				run.BusinessBlocked, run.BusinessTotal, replayResp.Body.String())
		}
	}

	promoteResp := doAuthRequest(t, handler, http.MethodPost,
		base+"/api/shield/proposals/"+proposal.ID+"/promote", "", cookies)
	var promoted struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(promoteResp.Body.Bytes(), &promoted); err != nil ||
		promoteResp.Code != http.StatusOK || promoted.Status != models.ProposalActive {
		t.Fatalf("promote = %d status=%s body=%s", promoteResp.Code, promoted.Status, promoteResp.Body.String())
	}

	statsResp := doAuthRequest(t, handler, http.MethodGet,
		base+"/api/shield/loop/stats?days=30", "", cookies)
	if statsResp.Code != http.StatusOK {
		t.Fatalf("stats = %d body=%s", statsResp.Code, statsResp.Body.String())
	}
	var stats struct {
		Protection struct {
			Covered int     `json:"covered"`
			Total   int     `json:"total"`
			Rate    float64 `json:"rate"`
		} `json:"protection"`
		EffectiveRate     float64 `json:"effective_rate"`
		FalsePositiveRate float64 `json:"false_positive_rate"`
		ByCWE             []struct {
			CWE     string `json:"cwe"`
			Covered bool   `json:"covered"`
			Active  int    `json:"active"`
		} `json:"by_cwe"`
	}
	if err := json.Unmarshal(statsResp.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if stats.Protection.Covered < 1 || stats.Protection.Total == 0 ||
		stats.EffectiveRate < 0.99 || stats.FalsePositiveRate > 0.001 {
		t.Fatalf("stats = %+v", stats)
	}
	covered := false
	for _, item := range stats.ByCWE {
		if item.CWE == "CWE-89" && item.Covered && item.Active > 0 {
			covered = true
		}
	}
	if !covered {
		t.Fatalf("CWE-89 not covered: %+v", stats.ByCWE)
	}
}
