package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"bladedr/internal/rules"
	"bladedr/internal/store"
)

// Routes that only admin tests exercised indirectly, or not at all: export targets
// and their dead letters, sensor tokens, audit, archive and retention, scan jobs,
// response listings, the public endpoints and MFA removal.

func TestExportTargetsAdminFlow(t *testing.T) {
	a, tok := newTestAPI(t)
	withCrypto(t, a)
	admin := tok[store.RoleAdmin]
	ctx := context.Background()

	for _, role := range []string{store.RoleOperator, store.RoleViewer} {
		if w := do(a, http.MethodGet, "/api/v1/export-targets", tok[role], nil); w.Code != http.StatusForbidden {
			t.Errorf("%s listed export targets: %d", role, w.Code)
		}
		if w := do(a, http.MethodGet, "/api/v1/export-dlq", tok[role], nil); w.Code != http.StatusForbidden {
			t.Errorf("%s read the dead-letter queue: %d", role, w.Code)
		}
	}

	bad := []map[string]any{
		{"name": "", "type": "webhook", "config": map[string]string{"url": "https://x.example"}},
		{"name": "n", "type": "webhook", "config": map[string]string{"url": "ftp://x.example"}},
		{"name": "n", "type": "webhook", "config": map[string]string{"url": "https://x.example", "api_token": "t"}},
		{"name": "n", "type": "syslog", "config": map[string]string{"network": "icmp", "address": "h:514"}},
		{"name": "n", "type": "syslog", "config": map[string]string{"address": "no-port"}},
		{"name": "n", "type": "kafka", "config": map[string]string{}},
	}
	for _, body := range bad {
		if w := do(a, http.MethodPost, "/api/v1/export-targets", admin, body); w.Code != http.StatusBadRequest {
			t.Errorf("accepted %v: %d %s", body, w.Code, w.Body)
		}
	}

	w := do(a, http.MethodPost, "/api/v1/export-targets", admin, map[string]any{
		"name": " siem ", "type": "elasticsearch", "secret": "ApiKey abc",
		"config": map[string]string{"url": "https://es.example:9200/bladedr"},
	})
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "abc") {
		t.Fatalf("the secret came back in the response: %s", w.Body)
	}
	var target store.ExportTarget
	mustDecode(t, w, &target)
	stored, _ := a.Store.GetExportTarget(ctx, target.ID)
	if target.Name != "siem" || !target.Enabled || len(stored.SecretEnc) == 0 || string(stored.SecretEnc) == "ApiKey abc" {
		t.Fatalf("created target: %+v, secret stored sealed: %v", target, len(stored.SecretEnc) > 0)
	}

	if w := do(a, http.MethodPatch, "/api/v1/export-targets/"+target.ID, admin, map[string]any{
		"enabled": false, "secret": "", "config": map[string]string{"url": "https://es2.example"},
	}); w.Code != http.StatusOK {
		t.Fatalf("patch = %d %s", w.Code, w.Body)
	}
	stored, _ = a.Store.GetExportTarget(ctx, target.ID)
	if stored.Enabled || stored.SecretEnc != nil || stored.Config["url"] != "https://es2.example" {
		t.Fatalf("after patch: %+v", stored)
	}
	if w := do(a, http.MethodPatch, "/api/v1/export-targets/"+target.ID, admin, map[string]any{"type": "syslog"}); w.Code != http.StatusBadRequest {
		t.Fatalf("patch to an incomplete type = %d", w.Code)
	}
	if w := do(a, http.MethodGet, "/api/v1/export-targets", admin, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), target.ID) {
		t.Fatalf("list = %d %s", w.Code, w.Body)
	}

	// A delivery that failed for good shows in the dead-letter queue and can be retried.
	if w := do(a, http.MethodPatch, "/api/v1/export-targets/"+target.ID, admin, map[string]any{"enabled": true}); w.Code != http.StatusOK {
		t.Fatal(w.Body)
	}
	h := &store.Host{Hostname: "h", PrimaryIP: "10.0.0.1", SSHPort: 22, Mode: store.ModeScanOnly, Status: store.StatusOnline}
	if err := a.Store.CreateHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	seedObs(t, a.Store, h.ID, "r1", "high")
	d, err := a.Store.ClaimExportDelivery(ctx, "w", time.Now().UTC().Add(time.Second), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Store.FailExportDelivery(ctx, d.ID, "w", "HTTP 401", time.Now().UTC(), true); err != nil {
		t.Fatal(err)
	}
	w = do(a, http.MethodGet, "/api/v1/export-dlq?limit=5", admin, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "HTTP 401") {
		t.Fatalf("dlq = %d %s", w.Code, w.Body)
	}
	if w := do(a, http.MethodPost, "/api/v1/export-dlq/"+d.ID+"/retry", admin, nil); w.Code != http.StatusAccepted {
		t.Fatalf("retry = %d %s", w.Code, w.Body)
	}
	if w := do(a, http.MethodPost, "/api/v1/export-dlq/"+d.ID+"/retry", admin, nil); w.Code != http.StatusNotFound {
		t.Fatalf("second retry = %d", w.Code)
	}

	if w := do(a, http.MethodDelete, "/api/v1/export-targets/"+target.ID, admin, nil); w.Code != http.StatusNoContent {
		t.Fatalf("delete = %d", w.Code)
	}
	if w := do(a, http.MethodGet, "/api/v1/export-targets/"+target.ID, admin, nil); w.Code != http.StatusNotFound {
		t.Fatalf("get deleted = %d", w.Code)
	}
}

func TestExportTargetSecretNeedsNodeKey(t *testing.T) {
	a, tok := newTestAPI(t) // no Crypto
	w := do(a, http.MethodPost, "/api/v1/export-targets", tok[store.RoleAdmin], map[string]any{
		"name": "s", "type": "webhook", "secret": "x", "config": map[string]string{"url": "https://x.example"},
	})
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("secret without a node key = %d %s", w.Code, w.Body)
	}
}

func TestSensorTokensAdminFlow(t *testing.T) {
	a, tok := newTestAPI(t)
	admin := tok[store.RoleAdmin]
	hostID := newResponseHost(t, a)
	base := "/api/v1/hosts/" + hostID + "/sensor-tokens"

	if w := do(a, http.MethodPost, base, tok[store.RoleOperator], nil); w.Code != http.StatusForbidden {
		t.Fatalf("operator minted a sensor token: %d", w.Code)
	}
	for _, ttl := range []string{"5m", "9000h", "soon"} {
		if w := do(a, http.MethodPost, base, admin, map[string]string{"ttl": ttl}); w.Code != http.StatusBadRequest {
			t.Errorf("ttl %q accepted: %d", ttl, w.Code)
		}
	}
	if w := do(a, http.MethodPost, "/api/v1/hosts/00000000-0000-0000-0000-000000000000/sensor-tokens", admin, nil); w.Code != http.StatusNotFound {
		t.Fatalf("token for an unknown host = %d", w.Code)
	}
	w := do(a, http.MethodPost, base, admin, map[string]string{"ttl": "48h"})
	if w.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var created struct {
		ID, Token string
		ExpiresAt time.Time `json:"expires_at"`
	}
	mustDecode(t, w, &created)
	if created.Token == "" || time.Until(created.ExpiresAt) > 49*time.Hour || time.Until(created.ExpiresAt) < 47*time.Hour {
		t.Fatalf("created: %+v", created)
	}

	// The token authenticates exactly that host's ingest endpoint.
	ingest := "/api/v1/hosts/" + hostID + "/events"
	if w := do(a, http.MethodPost, ingest, created.Token, []any{}); w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
		t.Fatalf("fresh token refused for its host: %d %s", w.Code, w.Body)
	}

	w = do(a, http.MethodGet, base, admin, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), created.ID) || strings.Contains(w.Body.String(), created.Token) {
		t.Fatalf("list = %d %s", w.Code, w.Body)
	}
	if w := do(a, http.MethodDelete, base+"/"+created.ID, admin, nil); w.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d %s", w.Code, w.Body)
	}
	if w := do(a, http.MethodPost, ingest, created.Token, []any{}); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token still ingests: %d", w.Code)
	}
}

func TestAuditArchiveAndRetentionRoutes(t *testing.T) {
	a, tok := newTestAPI(t)
	admin := tok[store.RoleAdmin]
	a.RetentionPolicy = store.RetentionPolicy{ObservationAge: 90 * 24 * time.Hour, ScanAge: 30 * 24 * time.Hour,
		AuditAge: 365 * 24 * time.Hour, ArchiveAge: 2 * 365 * 24 * time.Hour}

	for _, path := range []string{"/api/v1/audit", "/api/v1/archive", "/api/v1/retention"} {
		if w := do(a, http.MethodGet, path, tok[store.RoleOperator], nil); w.Code != http.StatusForbidden {
			t.Errorf("operator read %s: %d", path, w.Code)
		}
	}
	// The refusals above are themselves audited; page through them.
	w := do(a, http.MethodGet, "/api/v1/audit?limit=2", admin, nil)
	if w.Code != http.StatusOK || w.Header().Get("X-Next-Cursor") == "" {
		t.Fatalf("audit page 1 = %d, cursor %q: %s", w.Code, w.Header().Get("X-Next-Cursor"), w.Body)
	}
	var page1 []store.AuditEvent
	mustDecode(t, w, &page1)
	w = do(a, http.MethodGet, "/api/v1/audit?limit=2&cursor="+w.Header().Get("X-Next-Cursor"), admin, nil)
	var page2 []store.AuditEvent
	mustDecode(t, w, &page2)
	if len(page1) != 2 || len(page2) == 0 || page2[0].ID == page1[0].ID || page2[0].ID == page1[1].ID {
		t.Fatalf("pages overlap or are empty: %+v / %+v", page1, page2)
	}
	if !strings.Contains(page1[0].Action+page2[0].Action, "access.denied") {
		t.Fatalf("refusals were not audited: %+v", page1)
	}
	if w := do(a, http.MethodGet, "/api/v1/audit?cursor=bm90LWpzb24", admin, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("garbage cursor = %d", w.Code)
	}

	if w := do(a, http.MethodGet, "/api/v1/archive?kind=users", admin, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown archive kind = %d", w.Code)
	}
	if w := do(a, http.MethodGet, "/api/v1/archive?kind=observation&limit=10", admin, nil); w.Code != http.StatusOK {
		t.Fatalf("archive = %d %s", w.Code, w.Body)
	}
	w = do(a, http.MethodGet, "/api/v1/retention", admin, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"observations":"2160h0m0s"`) {
		t.Fatalf("retention policy = %d %s", w.Code, w.Body)
	}
	if w := do(a, http.MethodPost, "/api/v1/retention/run", admin, nil); w.Code != http.StatusOK {
		t.Fatalf("retention run = %d %s", w.Code, w.Body)
	}
}

func TestScanJobRoutes(t *testing.T) {
	a, tok := newTestAPI(t)
	operator, viewer := tok[store.RoleOperator], tok[store.RoleViewer]
	hostID := newResponseHost(t, a)

	if w := do(a, http.MethodPost, "/api/v1/hosts/"+hostID+"/scans", viewer, nil); w.Code != http.StatusForbidden {
		t.Fatalf("viewer triggered a scan: %d", w.Code)
	}
	if w := do(a, http.MethodPost, "/api/v1/hosts/00000000-0000-0000-0000-000000000000/scans", operator, nil); w.Code != http.StatusNotFound {
		t.Fatalf("scan of an unknown host = %d", w.Code)
	}
	w := do(a, http.MethodPost, "/api/v1/hosts/"+hostID+"/scans", operator, nil)
	if w.Code != http.StatusAccepted {
		t.Fatalf("trigger = %d %s", w.Code, w.Body)
	}
	var job store.ScanJob
	mustDecode(t, w, &job)
	if w.Header().Get("Location") != "/api/v1/scan-jobs/"+job.ID || job.Status != store.ScanJobQueued || job.Trigger != store.TriggerAPI {
		t.Fatalf("job: %+v location %q", job, w.Header().Get("Location"))
	}
	if w := do(a, http.MethodGet, "/api/v1/scan-jobs/"+job.ID, viewer, nil); w.Code != http.StatusOK {
		t.Fatalf("get job = %d", w.Code)
	}
	w = do(a, http.MethodGet, "/api/v1/scan-jobs?host="+hostID+"&limit=5", viewer, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), job.ID) {
		t.Fatalf("list jobs = %d %s", w.Code, w.Body)
	}
	if w := do(a, http.MethodGet, "/api/v1/hosts/"+hostID+"/scans", viewer, nil); w.Code != http.StatusOK {
		t.Fatalf("list scans = %d", w.Code)
	}
	if w := do(a, http.MethodGet, "/api/v1/scans/00000000-0000-0000-0000-000000000000", viewer, nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown scan = %d", w.Code)
	}

	a.Queue = nil
	if w := do(a, http.MethodPost, "/api/v1/hosts/"+hostID+"/scans", operator, nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("trigger without a queue = %d", w.Code)
	}
}

func TestResponseListingRoutes(t *testing.T) {
	a, tok := newTestAPI(t)
	hostID := newResponseHost(t, a)
	id := createResponseAction(t, a, tok[store.RoleOperator], hostID)

	w := do(a, http.MethodGet, "/api/v1/responses?host="+hostID, tok[store.RoleViewer], nil)
	var list []store.ResponseAction
	mustDecode(t, w, &list)
	if w.Code != http.StatusOK || len(list) != 1 || list[0].ID != id || list[0].Status != store.ResponsePending {
		t.Fatalf("list = %d %+v", w.Code, list)
	}
	if w := do(a, http.MethodGet, "/api/v1/responses/"+id, tok[store.RoleViewer], nil); w.Code != http.StatusOK {
		t.Fatalf("get = %d", w.Code)
	}
	if w := do(a, http.MethodGet, "/api/v1/responses/00000000-0000-0000-0000-000000000000", tok[store.RoleViewer], nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown = %d", w.Code)
	}
}

func TestPublicAndCatalogRoutes(t *testing.T) {
	a, tok := newTestAPI(t)
	w := do(a, http.MethodGet, "/openapi.yaml", "", nil)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/yaml") || !strings.Contains(w.Body.String(), "openapi:") {
		t.Fatalf("openapi = %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if w := do(a, http.MethodGet, "/healthz", "", nil); w.Code != http.StatusOK {
		t.Fatalf("healthz = %d", w.Code)
	}
	if w := do(a, http.MethodGet, "/api/v1/policies", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("policies without a session = %d", w.Code)
	}
	if w := do(a, http.MethodGet, "/api/v1/policies", tok[store.RoleViewer], nil); w.Code != http.StatusOK {
		t.Fatalf("policies = %d", w.Code)
	}
	if w := do(a, http.MethodGet, "/api/v1/rules/active", tok[store.RoleViewer], nil); w.Code != http.StatusNotImplemented {
		t.Fatalf("active rules without a loader = %d %s", w.Code, w.Body)
	}
	off := false
	a.ActiveRules = func(context.Context) ([]rules.Rule, error) {
		return []rules.Rule{{ID: "on"}, {ID: "off", Enabled: &off}}, nil
	}
	w = do(a, http.MethodGet, "/api/v1/rules/active", tok[store.RoleViewer], nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"on"`) || strings.Contains(w.Body.String(), `"off"`) {
		t.Fatalf("active rules must list only enabled ones = %d %s", w.Code, w.Body)
	}

	h := &store.Host{Hostname: "h", PrimaryIP: "10.0.0.1", SSHPort: 22, Mode: store.ModeScanOnly, Status: store.StatusOnline}
	if err := a.Store.CreateHost(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	o := seedObs(t, a.Store, h.ID, "rule-x", "high")
	w = do(a, http.MethodGet, "/api/v1/observations/"+o.ID, tok[store.RoleViewer], nil)
	var got store.Observation
	mustDecode(t, w, &got)
	if w.Code != http.StatusOK || got.RuleID != "rule-x" {
		t.Fatalf("observation = %d %+v", w.Code, got)
	}
	if w := do(a, http.MethodGet, "/api/v1/observations/00000000-0000-0000-0000-000000000000", tok[store.RoleViewer], nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown observation = %d", w.Code)
	}
}

func TestDisableMFA(t *testing.T) {
	a, tok := newTestAPI(t)
	withCrypto(t, a)
	viewer := tok[store.RoleViewer]

	if w := do(a, http.MethodDelete, "/api/v1/me/mfa", viewer, map[string]string{"password": "password123"}); w.Code != http.StatusBadRequest {
		t.Fatalf("disable without MFA = %d", w.Code)
	}
	w := do(a, http.MethodPost, "/api/v1/me/mfa/setup", viewer, map[string]string{"password": "password123"})
	var setup struct{ Secret string }
	if err := json.Unmarshal(w.Body.Bytes(), &setup); err != nil {
		t.Fatal(err)
	}
	if w := do(a, http.MethodPost, "/api/v1/me/mfa/confirm", viewer, map[string]string{"code": currentTOTP(t, setup.Secret)}); w.Code != http.StatusNoContent {
		t.Fatalf("confirm = %d", w.Code)
	}
	for _, body := range []map[string]string{
		{"password": "password123", "code": "000000"},
		{"password": "wrong", "code": currentTOTP(t, setup.Secret)},
	} {
		if w := do(a, http.MethodDelete, "/api/v1/me/mfa", viewer, body); w.Code != http.StatusUnauthorized {
			t.Fatalf("disable with %v = %d", body, w.Code)
		}
	}
	if w := do(a, http.MethodDelete, "/api/v1/me/mfa", viewer, map[string]string{"password": "password123", "code": currentTOTP(t, setup.Secret)}); w.Code != http.StatusNoContent {
		t.Fatalf("disable = %d %s", w.Code, w.Body)
	}
	u, _ := a.Store.GetUserByName(context.Background(), "viewer-user")
	if u.MFAEnabled || u.MFASecretEnc != nil {
		t.Fatalf("MFA still on: %+v", u)
	}
	if w := do(a, http.MethodPost, "/api/v1/login", "", map[string]string{"username": "viewer-user", "password": "password123"}); w.Code != http.StatusOK {
		t.Fatalf("login without a code after disabling MFA = %d", w.Code)
	}
}
