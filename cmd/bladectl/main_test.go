package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientAddsBearerAndFormatsJSON(t *testing.T) {
	c := &client{base: "https://control.example", token: "secret", http: &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "Bearer secret" {
				t.Errorf("authorization = %q", r.Header.Get("Authorization"))
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Header: make(http.Header)}, nil
		}),
	}}
	var out bytes.Buffer
	if err := c.request(http.MethodGet, "/api/v1/hosts", nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("output = %q", out.String())
	}
}

func TestRiskExportStreamsAndWritesPrivateFile(t *testing.T) {
	const body = "{\"label\":\"true_positive\"}\n{\"label\":\"false_positive\"}\n"
	c := &client{base: "https://control.example", token: "secret", http: &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/api/v1/risk/export" || r.Method != http.MethodGet {
				t.Errorf("request = %s %s", r.Method, r.URL.Path)
			}
			if r.URL.Query().Get("redact") != "true" {
				t.Errorf("redact query = %q, want true", r.URL.Query().Get("redact"))
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		}),
	}}
	var out bytes.Buffer
	if err := riskCmd(c, []string{"export", "--redact"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if out.String() != body {
		t.Fatalf("stdout export = %q", out.String())
	}

	path := filepath.Join(t.TempDir(), "risk.jsonl")
	if err := riskCmd(c, []string{"export", "--redact", "--out", path}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("export mode = %#o, want 0600", info.Mode().Perm())
	}
}

func TestRiskExportTightensExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "export.jsonl")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	c := &client{base: "https://control.example", http: &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}\n")), Header: make(http.Header)}, nil
		}),
	}}
	if err := riskCmd(c, []string{"export", "--out", path}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestRiskModelExport(t *testing.T) {
	const body = `{"format":"bladedr-risk-model","vocab":7}`
	c := &client{base: "https://control.example", token: "secret", http: &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/api/v1/risk/model" || r.Method != http.MethodGet {
				t.Errorf("request = %s %s", r.Method, r.URL.Path)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		}),
	}}
	var out bytes.Buffer
	if err := riskCmd(c, []string{"model", "export"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if out.String() != body {
		t.Fatalf("model export = %q", out.String())
	}
	// The documented form: --out after "export" has to reach the file.
	path := filepath.Join(t.TempDir(), "model.json")
	out.Reset()
	if err := riskCmd(c, []string{"model", "export", "--out", path}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(path)
	if err != nil || string(written) != body || out.Len() != 0 {
		t.Fatalf("--out ignored: file %q (%v), stdout %q", written, err, out.String())
	}
	for _, args := range [][]string{{"model"}, {"model", "export", "stray", "--out", path}, {"export", "stray"}} {
		if err := riskCmd(c, args, io.Discard, io.Discard); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
}

func TestResponsesRequestDefaultsToDryRunAndParsesParams(t *testing.T) {
	var request map[string]any
	c := &client{base: "https://control.example", token: "secret", http: &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/api/v1/responses" || r.Method != http.MethodPost {
				t.Errorf("request = %s %s", r.Method, r.URL.Path)
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Fatal(err)
			}
			return &http.Response{StatusCode: 201, Body: io.NopCloser(strings.NewReader(`{"id":"action-1"}`)), Header: make(http.Header)}, nil
		}),
	}}
	var out bytes.Buffer
	if err := responses(c, []string{"request", "--host", "host-1", "--playbook", "kill_process", "--param", "pid=42", "--param", "expected_exe=/usr/bin/test"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if request["dry_run"] != true {
		t.Fatalf("dry_run = %#v", request["dry_run"])
	}
	params, ok := request["params"].(map[string]any)
	if !ok || params["pid"] != "42" || params["expected_exe"] != "/usr/bin/test" {
		t.Fatalf("params = %#v", request["params"])
	}
}
