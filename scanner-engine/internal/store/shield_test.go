package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"skryx/scanner/internal/store"
	"skryx/scanner/models"
)

// TestShieldSiteAndEventPersistence 验证站点、域名验证、路由快照与事件游标。
func TestShieldSiteAndEventPersistence(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	policy, err := st.EnsureDefaultShieldPolicy(ctx, uuid.NewString())
	if err != nil {
		t.Fatalf("default policy: %v", err)
	}
	if policy.Name != "default" || policy.RequestBodyLimit <= 0 {
		t.Fatalf("policy = %#v", policy)
	}

	site := &models.ShieldSite{
		ID: uuid.NewString(), Name: "blog", UpstreamURL: "http://127.0.0.1:9000/base",
		TLSMode: "static", PolicyID: policy.ID, Mode: "observe", FailMode: "open", Enabled: true,
		Hostnames: []models.ShieldHostname{
			{Hostname: "a.test", SiteID: uuid.NewString(), VerificationToken: "tok-a", CreatedAt: time.Now()},
			{Hostname: "b.test", SiteID: uuid.NewString(), VerificationToken: "tok-b", CreatedAt: time.Now()},
		},
	}
	for index := range site.Hostnames {
		site.Hostnames[index].SiteID = site.ID
	}
	if err := st.CreateShieldSite(ctx, site); err != nil {
		t.Fatalf("create site: %v", err)
	}

	loaded, err := st.GetShieldSite(ctx, site.ID)
	if err != nil {
		t.Fatalf("get site: %v", err)
	}
	if len(loaded.Hostnames) != 2 || loaded.Policy == nil || loaded.Policy.ID != policy.ID {
		t.Fatalf("loaded site = %#v", loaded)
	}
	list, total, err := st.ListShieldSites(ctx, 10, 0)
	if err != nil || total != 1 || len(list) != 1 || len(list[0].Hostnames) != 2 {
		t.Fatalf("list total=%d len=%d err=%v", total, len(list), err)
	}

	if taken, err := st.ShieldHostnamesInUse(ctx, []string{"a.test"}, ""); err != nil || len(taken) != 1 {
		t.Fatalf("in use = %#v, %v", taken, err)
	}

	if _, err := st.MarkShieldHostnameChecked(ctx, "a.test", true, ""); err != nil {
		t.Fatalf("mark verified: %v", err)
	}
	routes, err := st.ListShieldRoutes(ctx)
	if err != nil || len(routes) != 1 || routes[0].Hostname != "a.test" {
		t.Fatalf("routes = %#v, %v", routes, err)
	}
	if routes[0].TLSMode != "static" {
		t.Fatalf("route tls mode = %q", routes[0].TLSMode)
	}

	loaded.Name = "blog-updated"
	beforeVersion := loaded.Version
	loaded.Hostnames = []models.ShieldHostname{
		{Hostname: "a.test", SiteID: site.ID, VerificationToken: "tok-a", CreatedAt: time.Now()},
		{Hostname: "c.test", SiteID: site.ID, VerificationToken: "tok-c", CreatedAt: time.Now()},
	}
	if err := st.UpdateShieldSite(ctx, loaded); err != nil {
		t.Fatalf("update site: %v", err)
	}
	updated, err := st.GetShieldSite(ctx, site.ID)
	if err != nil {
		t.Fatalf("get updated: %v", err)
	}
	if updated.Name != "blog-updated" || updated.Version <= beforeVersion {
		t.Fatalf("updated = %#v", updated)
	}
	if len(updated.Hostnames) != 2 {
		t.Fatalf("hostnames = %#v", updated.Hostnames)
	}
	for _, hostname := range updated.Hostnames {
		switch hostname.Hostname {
		case "a.test":
			if !hostname.Verified() {
				t.Fatalf("verified hostname lost verification: %#v", hostname)
			}
		case "c.test":
			if hostname.Verified() {
				t.Fatalf("new hostname must be unverified: %#v", hostname)
			}
		default:
			t.Fatalf("unexpected hostname %#v", hostname)
		}
	}

	now := time.Now()
	events := []*models.ShieldEvent{
		{
			ID: uuid.NewString(), SiteID: site.ID, RequestID: "req-1", ClientIP: "203.0.113.10",
			Method: "GET", Path: "/a", Action: "pass", DurationMs: 12, RequestBytes: 10,
			ResponseBytes: 100, Sampled: true, SampleRate: 0.01, OccurredAt: now.Add(-time.Minute),
			Detail: map[string]interface{}{"status": 200},
		},
		{
			ID: uuid.NewString(), SiteID: site.ID, RequestID: "req-2", ClientIP: "203.0.113.11",
			Method: "POST", Path: "/b", Action: "blocked", InboundScore: 12,
			Rules: []models.ShieldRuleHit{{RuleID: 942100, Message: "SQLi", Severity: "critical"}},
			CWE:   []string{"CWE-89"}, OccurredAt: now,
		},
	}
	if err := st.InsertShieldEvents(ctx, events); err != nil {
		t.Fatalf("insert events: %v", err)
	}
	items, err := st.ListShieldEvents(ctx, storeFilter(site.ID, ""))
	if err != nil || len(items) != 2 {
		t.Fatalf("list events len=%d err=%v", len(items), err)
	}
	if items[0].Action != "blocked" || len(items[0].Rules) != 1 || items[0].Rules[0].RuleID != 942100 {
		t.Fatalf("first event = %#v", items[0])
	}
	blocked, err := st.ListShieldEvents(ctx, storeFilter(site.ID, "blocked"))
	if err != nil || len(blocked) != 1 {
		t.Fatalf("blocked events = %d, %v", len(blocked), err)
	}
	if blocked[0].ClientIP != "203.0.113.11" || len(blocked[0].CWE) != 1 {
		t.Fatalf("blocked event = %#v", blocked[0])
	}

	if err := st.DeleteShieldSite(ctx, site.ID); err != nil {
		t.Fatalf("delete site: %v", err)
	}
	routes, err = st.ListShieldRoutes(ctx)
	if err != nil || len(routes) != 0 {
		t.Fatalf("routes after delete = %#v, %v", routes, err)
	}

	sha := strings.Repeat("a", 64)
	if err := st.RecordShieldRuleVersion(ctx, "4.25.0", sha, 690); err != nil {
		t.Fatalf("record rule version: %v", err)
	}
	active, err := st.GetActiveShieldRuleVersion(ctx)
	if err != nil || active.Version != "4.25.0" || active.RuleCount != 690 || active.SHA256Hex != sha {
		t.Fatalf("active rule version = %#v, %v", active, err)
	}
	if err := st.RecordShieldRuleVersion(ctx, "4.25.0", sha, 691); err != nil {
		t.Fatalf("record same rule version: %v", err)
	}
	active, err = st.GetActiveShieldRuleVersion(ctx)
	if err != nil || active.RuleCount != 691 {
		t.Fatalf("updated rule count = %#v, %v", active, err)
	}
	if err := st.RecordShieldRuleVersion(ctx, "4.26.0", strings.Repeat("b", 64), 700); err != nil {
		t.Fatalf("record new rule version: %v", err)
	}
	active, err = st.GetActiveShieldRuleVersion(ctx)
	if err != nil || active.Version != "4.26.0" || active.RuleCount != 700 {
		t.Fatalf("new active rule version = %#v, %v", active, err)
	}
}

func storeFilter(siteID, action string) store.ShieldEventFilter {
	return store.ShieldEventFilter{SiteID: siteID, Action: action, Limit: 20}
}
