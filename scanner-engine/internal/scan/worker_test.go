package scan

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/riverqueue/river"
	"go.uber.org/zap"

	"skryx/scanner/internal/httpclient"
	"skryx/scanner/internal/nuclei"
	tplindex "skryx/scanner/internal/templates"
	"skryx/scanner/models"
)

// 行为基线：拆分与重构必须保持以下扫描流水线语义不变。

type fakeStore struct {
	runnable  bool
	status    string
	finishErr error
	insertErr error

	finished     []string
	inserted     int
	progress     int
	targetsSaved int
}

func (f *fakeStore) MarkRunning(context.Context, string) (bool, error) { return f.runnable, nil }

func (f *fakeStore) GetTask(context.Context, string) (*models.ScanTask, error) {
	status := f.status
	if status == "" {
		status = "running"
	}
	return &models.ScanTask{ID: "task-1", Status: status}, nil
}

func (f *fakeStore) FinishTask(_ context.Context, _, status, _ string, _, _, _ int) error {
	f.finished = append(f.finished, status)
	return f.finishErr
}

func (f *fakeStore) InsertResults(_ context.Context, vulns []*models.Vulnerability) error {
	if f.insertErr != nil {
		return f.insertErr
	}
	f.inserted += len(vulns)
	return nil
}

func (f *fakeStore) SaveTargetInfo(context.Context, string, *models.TargetInfo) error {
	f.targetsSaved++
	return nil
}

func (f *fakeStore) UpdateProgress(context.Context, string, int, int, int) error {
	f.progress++
	return nil
}

type fakeProber struct{}

func (fakeProber) Do(context.Context, string, string, map[string]string, []byte) (*httpclient.Response, error) {
	return &httpclient.Response{StatusCode: http.StatusOK, Header: http.Header{}}, nil
}

type fakeCrawler struct {
	urls    []string
	err     error
	calls   int
	headers map[string]string
}

func (f *fakeCrawler) Start(_ context.Context, _ string, _, _, _, _ int, headers map[string]string, _ string) ([]string, error) {
	f.calls++
	f.headers = headers
	return f.urls, f.err
}

type fakeScanner struct {
	results []nuclei.Result
	err     error
	calls   int
	urls    []string
	opts    nuclei.RunOptions
}

func (f *fakeScanner) Run(_ context.Context, targets []string, opts nuclei.RunOptions) ([]nuclei.Result, error) {
	f.calls++
	f.urls = targets
	f.opts = opts
	return f.results, f.err
}

type fakeLoginRunner struct {
	headers map[string]string
	err     error
	calls   int
	target  string
}

func (f *fakeLoginRunner) Run(_ context.Context, target string, _ *models.ScanLogin, _ string, _ int) (map[string]string, error) {
	f.calls++
	f.target = target
	return f.headers, f.err
}

type fakeLookup struct{}

func (fakeLookup) LookupByID(string) (*tplindex.Template, bool) {
	return &tplindex.Template{Category: "sqli"}, true
}

func newTestWorker(store WorkerStore, crawl TargetCrawler, scanner TemplateScanner) *Worker {
	return &Worker{
		store:         store,
		http:          fakeProber{},
		crawler:       crawl,
		nuclei:        scanner,
		templateIndex: fakeLookup{},
		login:         loginRunner{},
		maxPages:      10,
		log:           zap.NewNop(),
	}
}

func TestWorkCompletesAndPersistsResults(t *testing.T) {
	store := &fakeStore{runnable: true}
	crawl := &fakeCrawler{urls: []string{"http://target.test/a"}}
	scanner := &fakeScanner{results: []nuclei.Result{
		{Name: "SQL Injection", MatchedAt: "http://target.test/a", TemplateID: "tpl-1", Severity: "high"},
	}}

	worker := newTestWorker(store, crawl, scanner)
	err := worker.Work(context.Background(), &river.Job[ScanArgs]{
		Args: ScanArgs{TaskID: "task-1", Targets: []string{"http://target.test"}},
	})
	if err != nil {
		t.Fatalf("Work: %v", err)
	}
	if len(store.finished) != 1 || store.finished[0] != "completed" {
		t.Fatalf("finished = %#v", store.finished)
	}
	if store.inserted != 1 {
		t.Fatalf("inserted = %d", store.inserted)
	}
	if store.targetsSaved != 1 || store.progress != 1 {
		t.Fatalf("targetsSaved=%d progress=%d", store.targetsSaved, store.progress)
	}
	// 入口目标始终保留，爬虫发现的同主机 URL 一并进入扫描
	if len(scanner.urls) != 2 {
		t.Fatalf("scanner urls = %#v", scanner.urls)
	}
}

func TestWorkSkipsNonRunnableTask(t *testing.T) {
	store := &fakeStore{runnable: false}
	crawl := &fakeCrawler{}
	scanner := &fakeScanner{}

	worker := newTestWorker(store, crawl, scanner)
	if err := worker.Work(context.Background(), &river.Job[ScanArgs]{
		Args: ScanArgs{TaskID: "task-1", Targets: []string{"http://target.test"}},
	}); err != nil {
		t.Fatalf("Work: %v", err)
	}
	if crawl.calls != 0 || scanner.calls != 0 {
		t.Fatalf("pipeline must not run: crawler=%d scanner=%d", crawl.calls, scanner.calls)
	}
	if len(store.finished) != 0 {
		t.Fatalf("finished = %#v", store.finished)
	}
}

func TestWorkFallsBackWhenCrawlFails(t *testing.T) {
	store := &fakeStore{runnable: true}
	crawl := &fakeCrawler{err: errors.New("katana down")}
	scanner := &fakeScanner{}

	worker := newTestWorker(store, crawl, scanner)
	if err := worker.Work(context.Background(), &river.Job[ScanArgs]{
		Args: ScanArgs{TaskID: "task-1", Targets: []string{"http://target.test"}},
	}); err != nil {
		t.Fatalf("Work: %v", err)
	}
	if scanner.calls != 1 {
		t.Fatalf("scanner calls = %d", scanner.calls)
	}
	if len(scanner.urls) != 1 || scanner.urls[0] != "http://target.test" {
		t.Fatalf("fallback urls = %#v", scanner.urls)
	}
	if store.finished[0] != "completed" {
		t.Fatalf("finished = %#v", store.finished)
	}
}

func TestWorkFailsWhenPersistFails(t *testing.T) {
	store := &fakeStore{runnable: true, insertErr: errors.New("db down")}
	crawl := &fakeCrawler{}
	scanner := &fakeScanner{results: []nuclei.Result{{Name: "X", MatchedAt: "http://target.test"}}}

	worker := newTestWorker(store, crawl, scanner)
	err := worker.Work(context.Background(), &river.Job[ScanArgs]{
		Args: ScanArgs{TaskID: "task-1", Targets: []string{"http://target.test"}},
	})
	if err == nil {
		t.Fatal("expected persistence error")
	}
	if len(store.finished) != 1 || store.finished[0] != "failed" {
		t.Fatalf("finished = %#v", store.finished)
	}
}

func TestWorkMarksStoppedTask(t *testing.T) {
	store := &fakeStore{runnable: true, status: "stopped"}
	crawl := &fakeCrawler{}
	scanner := &fakeScanner{}

	worker := newTestWorker(store, crawl, scanner)
	if err := worker.Work(context.Background(), &river.Job[ScanArgs]{
		Args: ScanArgs{TaskID: "task-1", Targets: []string{"http://target.test"}},
	}); err != nil {
		t.Fatalf("Work: %v", err)
	}
	if len(store.finished) != 1 || store.finished[0] != "stopped" {
		t.Fatalf("finished = %#v", store.finished)
	}
}

// TestWorkAppliesLoginSession 验证登录会话注入探测、爬取与模板检测。
func TestWorkAppliesLoginSession(t *testing.T) {
	store := &fakeStore{runnable: true}
	crawl := &fakeCrawler{}
	scanner := &fakeScanner{}
	login := &fakeLoginRunner{headers: map[string]string{"Cookie": "session=abc"}}

	worker := newTestWorker(store, crawl, scanner)
	worker.login = login
	err := worker.Work(context.Background(), &river.Job[ScanArgs]{
		Args: ScanArgs{
			TaskID:  "task-1",
			Targets: []string{"http://target.test"},
			Headers: map[string]string{"X-Test": "1"},
			Login:   &models.ScanLogin{Steps: []models.ScanLoginStep{{URL: "/login"}}},
		},
	})
	if err != nil {
		t.Fatalf("Work: %v", err)
	}
	if login.calls != 1 || login.target != "http://target.test" {
		t.Fatalf("login calls=%d target=%q", login.calls, login.target)
	}
	if crawl.headers["Cookie"] != "session=abc" || crawl.headers["X-Test"] != "1" {
		t.Fatalf("crawler headers = %#v", crawl.headers)
	}
	if scanner.opts.Headers["Cookie"] != "session=abc" || scanner.opts.Headers["X-Test"] != "1" {
		t.Fatalf("scanner headers = %#v", scanner.opts.Headers)
	}
}

// TestWorkFailsWhenLoginFails 验证登录失败会终止任务且不进入爬取与检测。
func TestWorkFailsWhenLoginFails(t *testing.T) {
	store := &fakeStore{runnable: true}
	crawl := &fakeCrawler{}
	scanner := &fakeScanner{}
	login := &fakeLoginRunner{err: errors.New("invalid credentials")}

	worker := newTestWorker(store, crawl, scanner)
	worker.login = login
	err := worker.Work(context.Background(), &river.Job[ScanArgs]{
		Args: ScanArgs{
			TaskID:  "task-1",
			Targets: []string{"http://target.test"},
			Login:   &models.ScanLogin{Steps: []models.ScanLoginStep{{URL: "/login"}}},
		},
	})
	if err == nil {
		t.Fatal("expected login failure")
	}
	if crawl.calls != 0 || scanner.calls != 0 {
		t.Fatalf("pipeline must not run after login failure: crawler=%d scanner=%d", crawl.calls, scanner.calls)
	}
	if len(store.finished) != 1 || store.finished[0] != "failed" {
		t.Fatalf("finished = %#v", store.finished)
	}
}
