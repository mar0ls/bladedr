package export

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"bladedr/internal/secrets"
	"bladedr/internal/store"
)

func nodeCrypto(t *testing.T) *secrets.Crypto {
	t.Helper()
	_, priv, err := secrets.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	c, err := secrets.FromNodeKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// outbox seeds one target and one observation, so exactly one delivery is queued.
func outbox(t *testing.T, target *store.ExportTarget) (*store.Memory, *store.Observation) {
	t.Helper()
	ctx := context.Background()
	st := store.NewMemory()
	target.Enabled = true
	if err := st.CreateExportTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	host := &store.Host{Hostname: "web-01", PrimaryIP: "10.0.0.5"}
	if err := st.CreateHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	o, err := st.UpsertObservation(ctx, &store.Observation{HostID: host.ID, Source: store.SourceAgentlessProbe,
		RuleID: "r1", Title: "alert", Severity: "high", DedupKey: "d1"})
	if err != nil {
		t.Fatal(err)
	}
	return st, o
}

// Elasticsearch gets a PUT to the document id (so a redelivery overwrites rather than
// duplicates) with the sealed API key, decrypted only at send time.
func TestElasticsearchDeliveryUsesDocumentIDAndAPIKey(t *testing.T) {
	crypto := nodeCrypto(t)
	sealed, err := crypto.Seal([]byte("c2VjcmV0"))
	if err != nil {
		t.Fatal(err)
	}
	var got *http.Request
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, body = r, string(b)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	st, obs := outbox(t, &store.ExportTarget{Name: "es", Type: store.ExportElasticsearch, SecretEnc: sealed,
		Config: map[string]string{"url": srv.URL + "/", "index": "edr alerts"}})
	w := &Worker{Store: st, Crypto: crypto}
	if worked, err := w.RunOne(context.Background()); !worked || err != nil {
		t.Fatalf("RunOne = %v, %v", worked, err)
	}
	if got == nil || got.Method != http.MethodPut || got.URL.EscapedPath() != "/edr%20alerts/_doc/"+obs.ID {
		t.Fatalf("request: %v %v", got.Method, got.URL)
	}
	if got.Header.Get("Authorization") != "ApiKey c2VjcmV0" {
		t.Fatalf("authorization = %q", got.Header.Get("Authorization"))
	}
	if !strings.Contains(body, `"rule"`) || !strings.Contains(body, "web-01") {
		t.Fatalf("payload is not the ECS document: %s", body)
	}
	if dead, _ := st.ListDeadExportDeliveries(context.Background(), 10); len(dead) != 0 {
		t.Fatalf("delivered document went to the dead letters: %+v", dead)
	}
}

// Server errors and 429 are retried later; other 4xx answers will not change on
// retry and go straight to the dead letters.
func TestHTTPStatusDecidesRetryOrDeadLetter(t *testing.T) {
	for _, tc := range []struct {
		status int
		dead   bool
	}{
		{http.StatusInternalServerError, false},
		{http.StatusTooManyRequests, false},
		{http.StatusUnauthorized, true},
		{http.StatusNotFound, true},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status) }))
			defer srv.Close()
			ctx := context.Background()
			st, _ := outbox(t, &store.ExportTarget{Name: "hook", Type: store.ExportWebhook, Config: map[string]string{"url": srv.URL}})
			w := &Worker{Store: st}
			if worked, err := w.RunOne(ctx); !worked || err != nil {
				t.Fatalf("RunOne = %v, %v", worked, err)
			}
			dead, _ := st.ListDeadExportDeliveries(ctx, 10)
			if (len(dead) == 1) != tc.dead {
				t.Fatalf("dead letters %+v, want dead=%v", dead, tc.dead)
			}
			if !tc.dead {
				// Retried no sooner than the backoff.
				if _, err := st.ClaimExportDelivery(ctx, "probe", time.Now().UTC().Add(20*time.Second), time.Minute); err == nil {
					t.Fatal("retry scheduled sooner than 30s")
				}
				if _, err := st.ClaimExportDelivery(ctx, "probe", time.Now().UTC().Add(31*time.Second), time.Minute); err != nil {
					t.Fatalf("retry not scheduled after the backoff: %v", err)
				}
			}
		})
	}
}

func TestSecretWithoutNodeKeyIsPermanent(t *testing.T) {
	ctx := context.Background()
	st, _ := outbox(t, &store.ExportTarget{Name: "hook", Type: store.ExportWebhook, SecretEnc: []byte("sealed"),
		Config: map[string]string{"url": "https://siem.example"}})
	if worked, err := (&Worker{Store: st}).RunOne(ctx); !worked || err != nil {
		t.Fatalf("RunOne = %v, %v", worked, err)
	}
	dead, _ := st.ListDeadExportDeliveries(ctx, 10)
	if len(dead) != 1 || !strings.Contains(dead[0].LastError, "cannot be decrypted") {
		t.Fatalf("dead letters: %+v", dead)
	}
}

func TestUnsupportedTargetTypeIsPermanent(t *testing.T) {
	ctx := context.Background()
	st, _ := outbox(t, &store.ExportTarget{Name: "x", Type: "kafka", Config: map[string]string{}})
	if _, err := (&Worker{Store: st}).RunOne(ctx); err != nil {
		t.Fatal(err)
	}
	if dead, _ := st.ListDeadExportDeliveries(ctx, 10); len(dead) != 1 {
		t.Fatalf("dead letters: %+v", dead)
	}
}

// Run starts the workers, drains the outbox and stops when the context ends.
func TestRunDrainsOutboxAndStops(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Header.Get("Idempotency-Key")] = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	st, _ := outbox(t, &store.ExportTarget{Name: "hook", Type: store.ExportWebhook, Config: map[string]string{"url": srv.URL}})
	host := &store.Host{Hostname: "db-01"}
	if err := st.CreateHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"d2", "d3", "d4"} {
		if _, err := st.UpsertObservation(ctx, &store.Observation{HostID: host.ID, Source: store.SourceAgentlessProbe,
			RuleID: "r", Title: "t", Severity: "low", DedupKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	var logs []string
	w := &Worker{Store: st, Workers: 3, PollInterval: 10 * time.Millisecond,
		Logf: func(f string, a ...any) { mu.Lock(); logs = append(logs, f); mu.Unlock() }}
	stopped := make(chan struct{})
	go func() { w.Run(ctx); close(stopped) }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(seen)
		mu.Unlock()
		if n == 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("delivered %d of 4", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	if len(logs) != 0 {
		t.Fatalf("worker logged errors: %v", logs)
	}
}
