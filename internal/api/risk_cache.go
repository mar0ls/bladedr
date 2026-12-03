package api

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"bladedr/internal/risk"
	"bladedr/internal/store"
)

// riskCacheTTL bounds how long a cached risk input may serve before it is rebuilt.
// Verdict and disposition writes through this server invalidate the cache
// immediately; the TTL only covers rows changed by another server instance that
// shares the database. Without it, an operator would have to wait for the other
// instance to be restarted to see its labels.
const riskCacheTTL = 30 * time.Second

// riskStatsResult is the /risk/stats payload. It is cached whole because each
// Evaluate runs seven grouped cross-validation passes, and reporting the logistic
// challenger doubles that; on a 10k-label set the pair costs roughly a second,
// while the endpoint is a dashboard page load.
type riskStatsResult struct {
	risk.Stats
	ProdLabeled  int `json:"prod_labeled"`
	LabPositives int `json:"lab_positives"`
	LabNegatives int `json:"lab_negatives"`
	// Logistic is the challenger fitted and validated under the same grouped
	// folds. It is reported alongside the production Naive Bayes figures, never
	// used for scoring, so the two can be compared on one page.
	Logistic risk.Stats `json:"logistic"`
}

// riskCache holds the inputs the two risk endpoints share. A page load used to
// re-read the lab dataset and fetch up to 10k labels per class per request; the
// cache now does that at most once per TTL or per write.
//
// gen is bumped by every invalidation. A computation records the generation it
// started from and only stores its result if the generation is unchanged, so a
// verdict written while a fit was running cannot be overwritten by the stale fit.
type riskCache struct {
	mu  sync.Mutex
	gen uint64

	labKey string
	labAt  time.Time
	lab    []*store.Observation

	labelsAt time.Time
	prod     []*store.Observation

	modelAt time.Time
	model   *risk.Model

	statsAt time.Time
	stats   *riskStatsResult
}

// invalidateRiskCache drops everything derived from the labelled set. The lab
// file itself is left alone: its cache is keyed by path, size and mtime, so a
// rewritten dataset invalidates itself.
func (a *API) invalidateRiskCache() {
	a.risk.mu.Lock()
	a.risk.gen++
	a.risk.labelsAt = time.Time{}
	a.risk.modelAt = time.Time{}
	a.risk.statsAt = time.Time{}
	a.risk.mu.Unlock()
}

// labDatasetKey identifies a dataset file by content-affecting metadata. An
// absent or unset dataset is the empty key, so removing the file invalidates a
// previously loaded one just like editing it does.
func labDatasetKey(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return fmt.Sprintf("%s:%d:%d", path, info.Size(), info.ModTime().UnixNano()), nil
}

// cachedLabDataset loads the labelled lab/imported dataset, reusing the previous
// parse (and in-memory observations) until the file changes or the TTL expires.
// A malformed file is returned as an error every time rather than cached: fixing
// it must not require a restart.
func (a *API) cachedLabDataset() ([]*store.Observation, error) {
	key, err := labDatasetKey(a.RiskDataset)
	if err != nil {
		return nil, err
	}

	a.risk.mu.Lock()
	if a.risk.labKey == key && time.Since(a.risk.labAt) < riskCacheTTL {
		lab := a.risk.lab
		a.risk.mu.Unlock()
		return lab, nil
	}
	previous := a.risk.labKey
	a.risk.mu.Unlock()

	var lab []*store.Observation
	if key != "" {
		lab, err = risk.LoadDataset(a.RiskDataset)
		if err != nil {
			return nil, err
		}
	}

	a.risk.mu.Lock()
	a.risk.labKey, a.risk.labAt, a.risk.lab = key, time.Now(), lab
	if previous != key {
		// The model and the evaluation depend on these rows, and there is no
		// cheap way to tell an identical rewrite from a changed one. A key
		// change is rare (dataset regeneration), so invalidate on it.
		a.risk.gen++
		a.risk.modelAt = time.Time{}
		a.risk.statsAt = time.Time{}
	}
	a.risk.mu.Unlock()
	return lab, nil
}

// cachedRiskLabels fetches the production training labels each class window
// independently, as productionRiskLabels does, and reuses the result for the TTL.
func (a *API) cachedRiskLabels(ctx context.Context) ([]*store.Observation, error) {
	a.risk.mu.Lock()
	if time.Since(a.risk.labelsAt) < riskCacheTTL {
		prod := a.risk.prod
		a.risk.mu.Unlock()
		return prod, nil
	}
	gen := a.risk.gen
	a.risk.mu.Unlock()

	prod, err := a.productionRiskLabels(ctx)
	if err != nil {
		return nil, err
	}

	a.risk.mu.Lock()
	if a.risk.gen == gen {
		a.risk.prod, a.risk.labelsAt = prod, time.Now()
	}
	a.risk.mu.Unlock()
	return prod, nil
}

// cachedRiskModel fits the scorer on production labels plus lab examples. The
// fit itself is cheap; caching it mainly avoids refetching the labelled set and
// rebuilding the combined slice on every ranking request.
func (a *API) cachedRiskModel(prod, lab []*store.Observation) *risk.Model {
	a.risk.mu.Lock()
	if time.Since(a.risk.modelAt) < riskCacheTTL {
		model := a.risk.model
		a.risk.mu.Unlock()
		return model
	}
	gen := a.risk.gen
	a.risk.mu.Unlock()

	train := make([]*store.Observation, 0, len(prod)+len(lab))
	train = append(train, prod...)
	train = append(train, lab...)
	if a.RiskAugment {
		train = risk.Augment(train, 1)
	}
	model := risk.Train(train)

	a.risk.mu.Lock()
	if a.risk.gen == gen {
		a.risk.model, a.risk.modelAt = model, time.Now()
	}
	a.risk.mu.Unlock()
	return model
}

// cachedRiskStats evaluates the labelled set, reusing a recent report. Callers
// load the lab dataset first so a rewritten file invalidates statsAt before the
// freshness check.
func (a *API) cachedRiskStats(prod, lab []*store.Observation) *riskStatsResult {
	a.risk.mu.Lock()
	if time.Since(a.risk.statsAt) < riskCacheTTL {
		stats := a.risk.stats
		a.risk.mu.Unlock()
		return stats
	}
	gen := a.risk.gen
	a.risk.mu.Unlock()

	result := &riskStatsResult{ProdLabeled: len(prod)}
	for _, o := range lab {
		switch risk.LabelOf(o.Verdict) {
		case risk.Positive:
			result.LabPositives++
		case risk.Negative:
			result.LabNegatives++
		}
	}
	combined := make([]*store.Observation, 0, len(prod)+len(lab))
	combined = append(combined, prod...)
	combined = append(combined, lab...)
	result.Stats = risk.Evaluate(combined)
	result.Logistic = risk.EvaluateLogistic(combined)

	a.risk.mu.Lock()
	if a.risk.gen == gen {
		a.risk.stats, a.risk.statsAt = result, time.Now()
	}
	a.risk.mu.Unlock()
	return result
}
