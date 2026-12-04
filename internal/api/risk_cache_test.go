package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bladedr/internal/store"
)

type scoredObservation struct {
	Risk struct {
		Trained bool `json:"trained"`
	} `json:"risk"`
}

func riskTrained(t *testing.T, a *API, tokens map[string]string) bool {
	t.Helper()
	res := do(a, http.MethodGet, "/api/v1/risk/observations", tokens[store.RoleViewer], nil)
	if res.Code != http.StatusOK {
		t.Fatalf("risk observations = %d: %s", res.Code, res.Body)
	}
	var got []scoredObservation
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, o := range got {
		if o.Risk.Trained {
			return true
		}
	}
	return false
}

// A verdict written through the API must not leave the previous fit serving until
// its TTL expires: the next ranking has to see the new label.
func TestRiskCacheInvalidatedByVerdictChange(t *testing.T) {
	a, tokens := newTestAPI(t)
	ctx := context.Background()
	for _, o := range []*store.Observation{
		{RuleID: "rule-real", DedupKey: "real", Status: store.ObsOpen, Verdict: "true_positive"},
		{RuleID: "rule-noise", DedupKey: "noise", Status: store.ObsOpen, Verdict: "false_positive"},
	} {
		if _, err := a.Store.UpsertObservation(ctx, o); err != nil {
			t.Fatal(err)
		}
	}

	if !riskTrained(t, a, tokens) {
		t.Fatal("model with one label per class should be trained")
	}

	noise, err := a.Store.ListObservations(ctx, store.ObservationFilter{Verdict: "false_positive"})
	if err != nil || len(noise) != 1 {
		t.Fatalf("false-positive rows = %d, %v", len(noise), err)
	}
	res := do(a, http.MethodPatch, "/api/v1/observations/"+noise[0].ID, tokens[store.RoleOperator],
		map[string]any{"verdict": "true_positive"})
	if res.Code != http.StatusNoContent {
		t.Fatalf("verdict patch = %d: %s", res.Code, res.Body)
	}

	// Both labels are now positive, so a fresh fit has one class and is untrained.
	// A cache hit from before the patch would still report trained.
	if riskTrained(t, a, tokens) {
		t.Fatal("risk cache served a model fitted before the verdict change")
	}
}

// Regenerating the lab dataset must be picked up without a restart, even when the
// stats report itself is still inside its TTL.
func TestRiskStatsReloadsChangedDataset(t *testing.T) {
	a, tokens := newTestAPI(t)
	a.RiskDataset = filepath.Join(t.TempDir(), "dataset.jsonl")
	write := func(records string) {
		t.Helper()
		if err := os.WriteFile(a.RiskDataset, []byte(records), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stats := func() (pos, neg int) {
		t.Helper()
		res := do(a, http.MethodGet, "/api/v1/risk/stats", tokens[store.RoleViewer], nil)
		if res.Code != http.StatusOK {
			t.Fatalf("risk stats = %d: %s", res.Code, res.Body)
		}
		var got struct {
			Pos int `json:"lab_positives"`
			Neg int `json:"lab_negatives"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got.Pos, got.Neg
	}

	write(`{"rule_id":"r","category":"test","severity":"high","label":"true_positive"}
{"rule_id":"r","category":"test","severity":"high","label":"false_positive"}
`)
	if pos, neg := stats(); pos != 1 || neg != 1 {
		t.Fatalf("first dataset counts = %d/%d, want 1/1", pos, neg)
	}

	// Different size, so the cache key changes even if mtime resolution is coarse.
	write(`{"rule_id":"r","category":"test","severity":"high","label":"true_positive"}
{"rule_id":"r2","category":"test","severity":"high","label":"true_positive"}
{"rule_id":"r","category":"test","severity":"high","label":"false_positive"}
`)
	if pos, neg := stats(); pos != 2 || neg != 1 {
		t.Fatalf("reloaded dataset counts = %d/%d, want 2/1", pos, neg)
	}
}

// /risk/stats reports the logistic challenger under the same protocol, so an
// operator can compare the two families on one page.
func TestRiskStatsReportsLogisticChallenger(t *testing.T) {
	a, tokens := newTestAPI(t)
	a.RiskDataset = filepath.Join(t.TempDir(), "dataset.jsonl")
	data := "{\"rule_id\":\"r\",\"category\":\"test\",\"severity\":\"high\",\"label\":\"true_positive\"}\n{\"rule_id\":\"r\",\"category\":\"test\",\"severity\":\"high\",\"label\":\"false_positive\"}\n"
	if err := os.WriteFile(a.RiskDataset, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	res := do(a, http.MethodGet, "/api/v1/risk/stats", tokens[store.RoleViewer], nil)
	if res.Code != http.StatusOK {
		t.Fatalf("risk stats = %d: %s", res.Code, res.Body)
	}
	var got struct {
		Labeled  int `json:"labeled"`
		Logistic struct {
			Labeled int `json:"labeled"`
		} `json:"logistic"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Labeled != 2 || got.Logistic.Labeled != 2 {
		t.Fatalf("labelled counts = NB %d, LR %d, want 2 each", got.Labeled, got.Logistic.Labeled)
	}
}

// A verdict submitted with blind=true must persist that provenance, and the stats
// report must count only those labels in the agreement sample.
func TestBlindVerdictRecordedAndReported(t *testing.T) {
	a, tokens := newTestAPI(t)
	ctx := context.Background()
	mk := func(key string) *store.Observation {
		t.Helper()
		o, err := a.Store.UpsertObservation(ctx, &store.Observation{
			RuleID: "rule-blind", DedupKey: key, Status: store.ObsOpen,
		})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	pos1, pos2, neg1, neg2 := mk("p1"), mk("p2"), mk("n1"), mk("n2")

	// One action path and three verdict paths, all blind.
	if res := do(a, http.MethodPatch, "/api/v1/observations/"+pos1.ID, tokens[store.RoleOperator],
		map[string]any{"action": "confirm_finding", "blind": true}); res.Code != http.StatusNoContent {
		t.Fatalf("blind action = %d: %s", res.Code, res.Body)
	}
	for _, o := range []*store.Observation{pos2} {
		if res := do(a, http.MethodPatch, "/api/v1/observations/"+o.ID, tokens[store.RoleOperator],
			map[string]any{"verdict": "true_positive", "blind": true}); res.Code != http.StatusNoContent {
			t.Fatalf("blind verdict = %d: %s", res.Code, res.Body)
		}
	}
	for _, o := range []*store.Observation{neg1, neg2} {
		if res := do(a, http.MethodPatch, "/api/v1/observations/"+o.ID, tokens[store.RoleOperator],
			map[string]any{"verdict": "false_positive", "blind": true}); res.Code != http.StatusNoContent {
			t.Fatalf("blind verdict = %d: %s", res.Code, res.Body)
		}
	}
	for _, o := range []*store.Observation{pos1, pos2, neg1, neg2} {
		got, err := a.Store.GetObservation(ctx, o.ID)
		if err != nil || !got.VerdictBlind {
			t.Fatalf("blind provenance not persisted on %s: %+v %v", o.DedupKey, got, err)
		}
	}

	res := do(a, http.MethodGet, "/api/v1/risk/stats", tokens[store.RoleViewer], nil)
	if res.Code != http.StatusOK {
		t.Fatalf("risk stats = %d: %s", res.Code, res.Body)
	}
	var got struct {
		BlindLabeled   int `json:"blind_labeled"`
		BlindPositives int `json:"blind_positives"`
		BlindNegatives int `json:"blind_negatives"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.BlindLabeled != 4 || got.BlindPositives != 2 || got.BlindNegatives != 2 {
		t.Fatalf("blind counts = %+v, want 4/2/2", got)
	}

	// A client that omits blind — e.g. one that displayed the ranking — is recorded
	// as non-blind.
	if res := do(a, http.MethodPatch, "/api/v1/observations/"+neg1.ID, tokens[store.RoleOperator],
		map[string]any{"verdict": "unknown"}); res.Code != http.StatusNoContent {
		t.Fatalf("non-blind verdict = %d: %s", res.Code, res.Body)
	}
	if got, _ := a.Store.GetObservation(ctx, neg1.ID); got.VerdictBlind {
		t.Fatal("omitted blind flag was recorded as blind")
	}
}

// The export is the input to an offline benchmark: only labelled rows, production
// features, the same validation group Evaluate uses, and no raw evidence. It is an
// admin action because it dumps analyst decisions and host identifiers in bulk.
func TestRiskExportStreamsLabelledRows(t *testing.T) {
	a, tokens := newTestAPI(t)
	ctx := context.Background()
	for _, o := range []*store.Observation{
		{HostID: "h1", RuleID: "rule-real", DedupKey: "real", Status: store.ObsOpen, Verdict: "true_positive"},
		{HostID: "h1", RuleID: "rule-noise", DedupKey: "noise", Status: store.ObsOpen, Verdict: "false_positive"},
		{HostID: "h1", RuleID: "rule-pending", DedupKey: "pending", Status: store.ObsOpen},
	} {
		if _, err := a.Store.UpsertObservation(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	a.RiskDataset = filepath.Join(t.TempDir(), "dataset.jsonl")
	lab := `{"technique":"cron-cradle","rule_id":"rule-lab","category":"persistence","severity":"high","label":"true_positive","evidence":{"path":"/tmp/.x/payload"}}` + "\n"
	if err := os.WriteFile(a.RiskDataset, []byte(lab), 0o600); err != nil {
		t.Fatal(err)
	}

	res := do(a, http.MethodGet, "/api/v1/risk/export", tokens[store.RoleAdmin], nil)
	if res.Code != http.StatusOK {
		t.Fatalf("export = %d: %s", res.Code, res.Body)
	}
	if ct := res.Header().Get("Content-Type"); !strings.Contains(ct, "ndjson") {
		t.Fatalf("content type = %q, want ndjson", ct)
	}
	dec := json.NewDecoder(res.Body)
	seen := map[string]riskExportRow{}
	for {
		var row riskExportRow
		err := dec.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[row.RuleID] = row
	}
	if len(seen) != 3 {
		t.Fatalf("exported rules = %v, want the two assessed findings plus the lab row", seen)
	}
	if _, ok := seen["rule-pending"]; ok {
		t.Fatal("unassessed finding was exported")
	}
	for rule, row := range seen {
		if len(row.Features) == 0 || row.Group == "" || row.Label == "" {
			t.Fatalf("%s: incomplete row %+v", rule, row)
		}
	}
	if got := seen["rule-real"].Group; got != "host:h1" {
		t.Fatalf("fleet group = %q, want host:h1", got)
	}
	if got := seen["rule-lab"].Group; got != "lab:cron-cradle" {
		t.Fatalf("lab group = %q, want lab:cron-cradle", got)
	}

	if res := do(a, http.MethodGet, "/api/v1/risk/export", tokens[store.RoleOperator], nil); res.Code != http.StatusForbidden {
		t.Fatalf("operator export = %d, want 403", res.Code)
	}
}

// Redaction must hide the identifiers while keeping the grouping and the rule feature
// token consistent, or the offline split and the per-rule baseline stop working.
func TestRiskExportRedactsIdentifiersConsistently(t *testing.T) {
	a, tokens := newTestAPI(t)
	ctx := context.Background()
	for _, o := range []*store.Observation{
		{HostID: "h1", RuleID: "secret-rule", DedupKey: "r1", Status: store.ObsOpen, Verdict: "true_positive", Title: "secret title"},
		{HostID: "h1", RuleID: "secret-rule", DedupKey: "r2", Status: store.ObsOpen, Verdict: "false_positive", Title: "secret title"},
	} {
		if _, err := a.Store.UpsertObservation(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	res := do(a, http.MethodGet, "/api/v1/risk/export?redact=true", tokens[store.RoleAdmin], nil)
	if res.Code != http.StatusOK {
		t.Fatalf("redacted export = %d: %s", res.Code, res.Body)
	}
	dec := json.NewDecoder(res.Body)
	var rows []riskExportRow
	for {
		var row riskExportRow
		err := dec.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2", len(rows))
	}
	if rows[0].RuleID != rows[1].RuleID || rows[0].Group != rows[1].Group {
		t.Fatalf("redaction broke consistency: %+v %+v", rows[0], rows[1])
	}
	for _, row := range rows {
		if row.HostID != "" || row.Title != "" || row.Category != "" || len(row.Mitre) != 0 {
			t.Fatalf("identifier leaked: %+v", row)
		}
		if row.RuleID == "secret-rule" || row.Group == "host:h1" || len(row.RuleID) != 16 {
			t.Fatalf("identifier not hashed: %+v", row)
		}
		found := false
		for _, f := range row.Features {
			if f == "rule:"+row.RuleID {
				found = true
			}
		}
		if !found {
			t.Fatalf("rule feature was not hashed consistently: %v", row.Features)
		}
		if row.Label != "true_positive" && row.Label != "false_positive" {
			t.Fatalf("label lost: %+v", row)
		}
	}
}

// The fitted model is a per-deployment artifact; only an admin may download it.
func TestRiskModelArtifactAdminOnly(t *testing.T) {
	a, tokens := newTestAPI(t)
	ctx := context.Background()
	for _, o := range []*store.Observation{
		{RuleID: "rule-real", DedupKey: "real", Status: store.ObsOpen, Verdict: "true_positive"},
		{RuleID: "rule-noise", DedupKey: "noise", Status: store.ObsOpen, Verdict: "false_positive"},
	} {
		if _, err := a.Store.UpsertObservation(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	res := do(a, http.MethodGet, "/api/v1/risk/model", tokens[store.RoleAdmin], nil)
	if res.Code != http.StatusOK {
		t.Fatalf("model = %d: %s", res.Code, res.Body)
	}
	var got struct {
		Format        string         `json:"format"`
		Model         string         `json:"model"`
		FeatureSchema string         `json:"feature_schema"`
		ProdLabeled   int            `json:"prod_labeled"`
		ClassDocs     map[string]int `json:"class_docs"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Format != "bladedr-risk-model" || got.Model != "multinomial_naive_bayes" {
		t.Fatalf("artifact = %+v", got)
	}
	if got.FeatureSchema == "" || got.ProdLabeled != 2 || got.ClassDocs["true_positive"] != 1 {
		t.Fatalf("artifact figures = %+v", got)
	}
	if res := do(a, http.MethodGet, "/api/v1/risk/model", tokens[store.RoleOperator], nil); res.Code != http.StatusForbidden {
		t.Fatalf("operator model = %d, want 403", res.Code)
	}
}

// The second stats request should reuse the training labels rather than query the
// store again: the per-class windows are the expensive part of the endpoint.
func TestRiskStatsCachesTrainingLabels(t *testing.T) {
	a, tokens := newTestAPI(t)
	st := &observationFilterStore{Memory: a.Store.(*store.Memory)}
	a.Store = st
	for i := 0; i < 2; i++ {
		if res := do(a, http.MethodGet, "/api/v1/risk/stats", tokens[store.RoleViewer], nil); res.Code != http.StatusOK {
			t.Fatalf("risk stats %d = %d: %s", i, res.Code, res.Body)
		}
	}
	if len(st.filters) != 2 {
		t.Fatalf("ListObservations calls = %d, want 2 (one per class, cached on the second request)", len(st.filters))
	}
}

// Rule ids and lab groups come from a small public set, so a redacted value must not
// be reproducible from the original, and two exports must not be joinable.
func TestRedactionIsKeyedPerExport(t *testing.T) {
	row := riskExportRow{RuleID: "deleted-running-binary", Group: "lab:T1053.003", Features: []string{"rule:deleted-running-binary"}}
	redact := func() riskExportRow {
		t.Helper()
		red, err := newRedactor()
		if err != nil {
			t.Fatal(err)
		}
		return red.row(row)
	}
	first, second := redact(), redact()
	if first.RuleID == second.RuleID || first.Group == second.Group {
		t.Fatalf("redaction is reproducible across exports: %+v %+v", first, second)
	}
	unkeyed := sha256.Sum256([]byte("rule\x00" + row.RuleID))
	if first.RuleID == hex.EncodeToString(unkeyed[:8]) {
		t.Fatal("rule id recoverable by hashing the public rule list")
	}
	if row.Features[0] != "rule:deleted-running-binary" {
		t.Fatalf("redaction modified the source row: %v", row.Features)
	}
}

// A verdict that lands after the inputs were read must not be hidden behind a fit
// or a report computed without it.
func TestRiskCacheDiscardsResultsFromStaleInputs(t *testing.T) {
	a, _ := newTestAPI(t)
	ctx := context.Background()
	inputs := func() riskInputs {
		t.Helper()
		lab, gen, err := a.labDataset()
		if err != nil {
			t.Fatal(err)
		}
		in, err := a.riskInputs(ctx, lab, gen)
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	stale := inputs()
	for _, o := range []*store.Observation{
		{RuleID: "rule-real", DedupKey: "real", Verdict: "true_positive"},
		{RuleID: "rule-noise", DedupKey: "noise", Verdict: "false_positive"},
	} {
		if _, err := a.Store.UpsertObservation(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	a.invalidateRiskCache()
	a.cachedRiskModel(stale)
	a.cachedRiskStats(stale)

	fresh := inputs()
	if !a.cachedRiskModel(fresh).Trained() {
		t.Fatal("a model fitted from stale inputs was cached")
	}
	if got := a.cachedRiskStats(fresh).Labeled; got != 2 {
		t.Fatalf("cached report labelled = %d, want 2", got)
	}
}

// With augmentation on, the exported counts include synthetic rows; the artifact
// has to say so.
func TestRiskModelArtifactDeclaresAugmentation(t *testing.T) {
	a, tokens := newTestAPI(t)
	a.RiskAugment = true
	res := do(a, http.MethodGet, "/api/v1/risk/model", tokens[store.RoleAdmin], nil)
	var got struct {
		Augmented bool `json:"augmented"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil || !got.Augmented {
		t.Fatalf("augmented not declared: %v %s", err, res.Body)
	}
}
