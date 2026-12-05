package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

func postAs(a *API, token, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	a.Routes().ServeHTTP(w, r)
	return w
}

// A stored secret an operator cannot read must not be redirected by one: neither to a
// different port, nor to a host whose pinned key the same request throws away.
func TestOperatorCannotRedirectStoredSecret(t *testing.T) {
	a, tokens, _ := sealingAPI(t)
	ctx := context.Background()
	cred := &store.Credential{Name: "fleet", Username: "scan", AuthType: store.AuthPassword, SecretEnc: []byte("sealed"), SudoSecretEnc: []byte("sealed-sudo")}
	if err := a.Store.CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	h := &store.Host{PrimaryIP: "192.0.2.10", SSHPort: 22, CredentialID: cred.ID, SSHHostKey: "pinned", Mode: store.ModeScanOnly}
	if err := a.Store.CreateHost(ctx, h); err != nil {
		t.Fatal(err)
	}
	unchanged := func(step string) {
		t.Helper()
		got, err := a.Store.GetHost(ctx, h.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.SSHPort != 22 || got.CredentialID != cred.ID || got.SSHHostKey != "pinned" {
			t.Fatalf("%s changed the connection: port %d, credential %q, key %q", step, got.SSHPort, got.CredentialID, got.SSHHostKey)
		}
	}
	op := tokens[store.RoleOperator]
	edit := "/ui/hosts/" + h.ID + "/edit"

	if w := do(a, http.MethodPatch, "/api/v1/hosts/"+h.ID, op, map[string]any{"ssh_port": 2222}); w.Code != http.StatusForbidden {
		t.Fatalf("operator API port change = %d, want 403", w.Code)
	}
	unchanged("API port change")
	if w := postAs(a, op, edit, url.Values{"ssh_port": {"2222"}}); w.Code != http.StatusForbidden {
		t.Fatalf("operator console port change = %d, want 403", w.Code)
	}
	unchanged("console port change")
	if w := postAs(a, op, edit, url.Values{"ssh_port": {"22"}, "sudo_password": {"x"}, "username": {"scan"}, "secret": {""}, "hostname": {"renamed"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("operator sudo password change = %d, want 303: %s", w.Code, w.Body)
	}
	got, _ := a.Store.GetHost(ctx, h.ID)
	cred.ID, h.SSHPort = got.CredentialID, 22
	if w := postAs(a, op, edit, url.Values{"ssh_port": {"22"}, "username": {"op"}, "auth_type": {"password"}, "secret": {"junk"}}); w.Code != http.StatusForbidden {
		t.Fatalf("operator new login keeping stored sudo password = %d, want 403", w.Code)
	}
	unchanged("replacing the login")
	// Supplying both secrets leaves nothing stored to leak.
	if w := postAs(a, op, edit, url.Values{"ssh_port": {"2222"}, "username": {"op"}, "auth_type": {"password"}, "secret": {"own"}, "sudo_password": {"own-sudo"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("operator replacing both secrets = %d, want 303: %s", w.Code, w.Body)
	}
}
