package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bladedr/internal/store"
)

func TestCrossOriginRequestsAreRefused(t *testing.T) {
	a := &API{Store: store.NewMemory(), TrustedOrigins: []string{"https://console.example"}}
	h := a.Routes()
	cases := []struct {
		name    string
		method  string
		headers map[string]string
		refused bool
	}{
		{"cross-site browser", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, true},
		{"sibling subdomain", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://other.example.com"}, true},
		{"old browser, foreign origin", http.MethodPost, map[string]string{"Origin": "https://evil.example"}, true},
		{"same origin", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://example.com"}, false},
		{"old browser, same host", http.MethodPost, map[string]string{"Origin": "http://example.com"}, false},
		{"command-line client", http.MethodPost, nil, false},
		{"trusted origin", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://console.example"}, false},
		{"cross-site navigation", http.MethodGet, map[string]string{"Sec-Fetch-Site": "cross-site"}, false},
	}
	for _, c := range cases {
		path := "/api/v1/login"
		req := httptest.NewRequest(c.method, "http://example.com"+path, strings.NewReader(`{"username":"a","password":"b"}`))
		req.Header.Set("Content-Type", "text/plain")
		for k, v := range c.headers {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		refused := w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), "cross-origin")
		if refused != c.refused {
			t.Errorf("%s: refused=%v (status %d), want %v", c.name, refused, w.Code, c.refused)
		}
	}
}
