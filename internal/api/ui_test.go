package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"bladedr/internal/rules"
	"bladedr/internal/store"
)

func TestUIPagesRender(t *testing.T) {
	a, tok := newTestAPI(t)
	a.ActiveRules = func(context.Context) ([]rules.Rule, error) { return nil, nil }
	admin := tok[store.RoleAdmin]

	// Seed a little data so the pages exercise their row-rendering paths.
	ctx := context.Background()
	_ = a.Store.CreateHost(ctx, &store.Host{Hostname: "web-01", PrimaryIP: "10.0.0.5"})
	_, _ = a.Store.UpsertObservation(ctx, &store.Observation{HostID: "h1", RuleID: "r", DedupKey: "k", Severity: "high", Source: "probe", Title: "finding"})

	for _, p := range []string{
		"/ui/dashboard", "/ui/observations", "/ui/risk", "/ui/hosts", "/ui/schedules",
		"/ui/rules", "/ui/policies", "/ui/users", "/ui/audit",
	} {
		if w := do(a, "GET", p, admin, nil); w.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", p, w.Code)
		}
	}
}

// The blind sample is stable for a given finding and covers only part of the queue;
// a page that hid every priority would be the unranked Findings view again.
func TestBlindSampleIsStableAndSelective(t *testing.T) {
	for i := 0; i < 50; i++ {
		id := fmt.Sprintf("id-%d", i)
		first, second := blindSample(id), blindSample(id)
		if first != second {
			t.Fatalf("blindSample(%q) is not deterministic", id)
		}
	}
	blind, ranked := 0, 0
	for i := 0; i < 1000; i++ {
		if blindSample(fmt.Sprintf("id-%d", i)) {
			blind++
		} else {
			ranked++
		}
	}
	if blind == 0 || ranked == 0 {
		t.Fatalf("blind sample = %d blind, %d ranked; both sections must occur", blind, ranked)
	}
}

// Blind rows must submit blind=true and ranked rows blind=false, and the blind row
// must not show a priority.
func TestRiskPageSeparatesBlindRows(t *testing.T) {
	a, tok := newTestAPI(t)
	ctx := context.Background()
	var blindID, rankedID string
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("obs-%d", i)
		if blindSample(id) {
			if blindID == "" {
				blindID = id
			}
		} else if rankedID == "" {
			rankedID = id
		}
		if blindID != "" && rankedID != "" {
			break
		}
	}
	for _, o := range []*store.Observation{
		{ID: blindID, RuleID: "rule-blind", DedupKey: "blind", Status: store.ObsOpen, Severity: "high", Source: store.SourceEBPFSensor},
		{ID: rankedID, RuleID: "rule-ranked", DedupKey: "ranked", Status: store.ObsOpen, Severity: "high", Source: store.SourceEBPFSensor},
	} {
		if _, err := a.Store.UpsertObservation(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	body := do(a, "GET", "/ui/risk", tok[store.RoleAdmin], nil).Body.String()
	if !strings.Contains(body, "rule-blind") || !strings.Contains(body, "rule-ranked") {
		t.Fatalf("risk page missing seeded findings")
	}
	if !strings.Contains(body, "riskAction('"+blindID+"','take_ownership',true)") {
		t.Fatalf("blind row does not submit blind=true")
	}
	if !strings.Contains(body, "riskAction('"+rankedID+"','take_ownership',false)") {
		t.Fatalf("ranked row does not submit blind=false")
	}
}

// The bare address used to answer 401. Signed out it must lead into the console, which
// then sends the visitor on to the login page; a path that does not exist must still
// not be mistaken for the root.
func TestBareAddressLeadsToTheConsole(t *testing.T) {
	a, _ := newTestAPI(t)
	w := do(a, "GET", "/", "", nil)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/ui/dashboard" {
		t.Fatalf("GET / signed out = %d Location=%q, want 302 to /ui/dashboard", w.Code, w.Header().Get("Location"))
	}
	w = do(a, "GET", "/ui/dashboard", "", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/ui/login" {
		t.Fatalf("GET /ui/dashboard signed out = %d Location=%q, want a redirect to /ui/login", w.Code, w.Header().Get("Location"))
	}
	if w := do(a, "GET", "/no-such-page", "", nil); w.Code == http.StatusFound || w.Code == http.StatusOK {
		t.Fatalf("GET /no-such-page = %d, must not be treated as the root", w.Code)
	}
}

func TestUIRootRedirectsToDashboard(t *testing.T) {
	a, tok := newTestAPI(t)
	w := do(a, "GET", "/ui", tok[store.RoleAdmin], nil)
	if w.Code != http.StatusFound && w.Code != http.StatusSeeOther {
		t.Fatalf("GET /ui = %d, want a redirect", w.Code)
	}
}

func TestUILoginPageIsPublic(t *testing.T) {
	a, _ := newTestAPI(t)
	if w := do(a, "GET", "/ui/login", "", nil); w.Code != http.StatusOK {
		t.Fatalf("GET /ui/login = %d, want 200", w.Code)
	}
}

// The tab icon is requested by the browser without credentials, including on the login
// page, so it must be reachable signed out, and every page must name it.
func TestUIFaviconIsPublicAndLinked(t *testing.T) {
	a, tok := newTestAPI(t)
	for _, p := range []string{"/ui/favicon.png", "/favicon.ico"} {
		w := do(a, "GET", p, "", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s signed out = %d, want 200", p, w.Code)
		}
		if ct := w.Header().Get("Content-Type"); ct != "image/png" {
			t.Errorf("GET %s Content-Type = %q, want image/png", p, ct)
		}
		if !bytes.HasPrefix(w.Body.Bytes(), []byte("\x89PNG\r\n\x1a\n")) {
			t.Errorf("GET %s did not return a PNG", p)
		}
	}
	for _, p := range []string{"/ui/login", "/ui/dashboard"} {
		token := ""
		if p != "/ui/login" {
			token = tok[store.RoleAdmin]
		}
		body := do(a, "GET", p, token, nil).Body.String()
		if !strings.Contains(body, `rel="icon"`) || !strings.Contains(body, "/ui/favicon.png") {
			t.Errorf("GET %s does not link the tab icon", p)
		}
	}
}

func TestUIAdminPagesRejectViewer(t *testing.T) {
	a, tok := newTestAPI(t)
	for _, p := range []string{"/ui/users", "/ui/audit"} {
		if w := do(a, "GET", p, tok[store.RoleViewer], nil); w.Code == http.StatusOK {
			t.Errorf("viewer GET %s = 200, want denied", p)
		}
	}
}

func TestUIEditHostForm(t *testing.T) {
	a, tok := newTestAPI(t)
	h := &store.Host{Hostname: "edit-me", PrimaryIP: "10.0.0.7"}
	if err := a.Store.CreateHost(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	if w := do(a, "GET", "/ui/hosts/"+h.ID+"/edit", tok[store.RoleAdmin], nil); w.Code != http.StatusOK {
		t.Fatalf("GET edit-host form = %d, want 200", w.Code)
	}
}
