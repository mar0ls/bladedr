package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"bladedr/internal/store"
)

func storedCredential(t *testing.T, a *API) string {
	t.Helper()
	c := &store.Credential{Name: "fleet", Username: "scan", AuthType: store.AuthPassword, SecretEnc: []byte("sealed")}
	if err := a.Store.CreateCredential(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	return c.ID
}

// A scan sends a password credential to whatever answers at the host's address, so
// choosing both the address and a stored credential reveals the secret.
func TestOnlyAdminBindsStoredCredential(t *testing.T) {
	a, tokens := newTestAPI(t)
	cred := storedCredential(t, a)
	body := map[string]any{"hostname": "elsewhere", "primary_ip": "192.0.2.10", "credential_id": cred}

	if w := do(a, http.MethodPost, "/api/v1/hosts", tokens[store.RoleOperator], body); w.Code != http.StatusForbidden {
		t.Fatalf("operator create with credential = %d, want 403", w.Code)
	}
	if w := do(a, http.MethodPost, "/api/v1/hosts", tokens[store.RoleAdmin], body); w.Code != http.StatusCreated {
		t.Fatalf("admin create with credential = %d, want 201: %s", w.Code, w.Body)
	}

	w := do(a, http.MethodPost, "/api/v1/hosts", tokens[store.RoleOperator], map[string]any{"hostname": "plain"})
	if w.Code != http.StatusCreated {
		t.Fatalf("operator create without credential = %d, want 201", w.Code)
	}
	var h store.Host
	if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	patch := map[string]any{"credential_id": cred}
	if w := do(a, http.MethodPatch, "/api/v1/hosts/"+h.ID, tokens[store.RoleOperator], patch); w.Code != http.StatusForbidden {
		t.Fatalf("operator patch credential = %d, want 403", w.Code)
	}
}

func TestPatchHostChangesCredentialAndPort(t *testing.T) {
	a, tokens := newTestAPI(t)
	cred := storedCredential(t, a)
	h := &store.Host{Hostname: "web-01", SSHPort: 22, Mode: store.ModeScanOnly}
	if err := a.Store.CreateHost(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/hosts/" + h.ID

	if w := do(a, http.MethodPatch, path, tokens[store.RoleAdmin], map[string]any{"credential_id": cred, "ssh_port": 2222}); w.Code != http.StatusOK {
		t.Fatalf("patch = %d: %s", w.Code, w.Body)
	}
	got, err := a.Store.GetHost(context.Background(), h.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CredentialID != cred || got.SSHPort != 2222 {
		t.Fatalf("host = credential %q port %d", got.CredentialID, got.SSHPort)
	}

	for name, body := range map[string]map[string]any{
		"unknown credential": {"credential_id": "00000000-0000-0000-0000-000000000000"},
		"port out of range":  {"ssh_port": 70000},
		"field not editable": {"primary_ip": "192.0.2.10"},
	} {
		if w := do(a, http.MethodPatch, path, tokens[store.RoleAdmin], body); w.Code < 400 || w.Code >= 500 {
			t.Errorf("%s = %d, want a client error", name, w.Code)
		}
	}
}

func TestBrowserSecurityHeaders(t *testing.T) {
	a, _ := newTestAPI(t)
	w := do(a, http.MethodGet, "/ui/login", "", nil)
	for k, want := range map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": "frame-ancestors 'none'",
		"Referrer-Policy":         "same-origin",
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}
