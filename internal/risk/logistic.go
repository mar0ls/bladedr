package risk

import (
	"math"
	"sort"

	"bladedr/internal/store"
)

// LogisticModel is a class-weighted L2 logistic-regression challenger to the
// Naive Bayes scorer. It uses the same structural features, so Evaluate can run
// the identical grouped protocol on both and the two reports can be read side by side.
//
// It is class-weighted to a flat prior because the labelled set's own balance is
// not a base rate: an attack range is mostly attacks and triage over-represents
// what an analyst chose to label. Naive Bayes gets the same treatment by ignoring
// the class prior entirely; without the weights the intercept would relearn it and
// the two scores would not be measuring the same question.
type LogisticModel struct {
	weights   map[string]float64
	bias      float64
	positives int
	negatives int
	// feats is the extractor this model was fitted with; Score must use the same one.
	// Nil means Features (the zero value stays usable).
	feats featureFn
}

// Training knobs. AdaGrad is used because the feature scale differs between the
// lab (dozens of rows, a few hundred tokens) and a fleet (thousands of rows): a
// fixed step that converges on one is wrong for the other, and a per-coordinate
// accumulator adapts without a tuning pass per deployment. The figures are not
// acceptance thresholds — Evaluate's grouped CV is what decides whether the fit is
// worth anything.
const (
	logisticIterations   = 200
	logisticLearningRate = 0.5
	logisticL2           = 1e-3
)

// TrainLogistic fits the challenger on the explicitly assessed subset of obs.
func TrainLogistic(obs []*store.Observation) *LogisticModel {
	return trainLogisticWith(obs, Features)
}

func trainLogisticWith(obs []*store.Observation, feats featureFn) *LogisticModel {
	m := &LogisticModel{weights: map[string]float64{}, feats: feats}
	if feats == nil {
		feats = Features
	}

	docs := make([][]string, 0, len(obs))
	labels := make([]Label, 0, len(obs))
	for _, o := range obs {
		lbl := LabelOf(o.Verdict)
		if lbl == Unlabeled {
			continue
		}
		docs = append(docs, feats(o))
		labels = append(labels, lbl)
		if lbl == Positive {
			m.positives++
		} else {
			m.negatives++
		}
	}
	if !m.Trained() {
		return m
	}

	// Index the vocabulary once, then train on integer feature ids rather than map
	// lookups per token per iteration.
	index := make(map[string]int, 32)
	ids := make([][]int, len(docs))
	for i, tokens := range docs {
		row := make([]int, 0, len(tokens))
		for _, token := range tokens {
			id, ok := index[token]
			if !ok {
				id = len(index)
				index[token] = id
			}
			row = append(row, id)
		}
		ids[i] = row
	}

	weights := make([]float64, len(index))
	accum := make([]float64, len(index))
	var bias, biasAccum float64
	grad := make([]float64, len(index))
	posWeight := 0.5 / float64(m.positives)
	negWeight := 0.5 / float64(m.negatives)

	for iter := 0; iter < logisticIterations; iter++ {
		clear(grad)
		var gradBias float64
		for i, row := range ids {
			z := bias
			for _, id := range row {
				z += weights[id]
			}
			y, sampleWeight := 0.0, negWeight
			if labels[i] == Positive {
				y, sampleWeight = 1.0, posWeight
			}
			g := sampleWeight * (sigmoid(z) - y)
			gradBias += g
			for _, id := range row {
				grad[id] += g
			}
		}
		for id := range weights {
			g := grad[id] + logisticL2*weights[id]
			accum[id] += g * g
			weights[id] -= logisticLearningRate * g / (math.Sqrt(accum[id]) + 1e-8)
		}
		biasAccum += gradBias * gradBias
		bias -= logisticLearningRate * gradBias / (math.Sqrt(biasAccum) + 1e-8)
	}

	for token, id := range index {
		if weights[id] != 0 {
			m.weights[token] = weights[id]
		}
	}
	m.bias = bias
	return m
}

func (m *LogisticModel) Trained() bool { return m.positives > 0 && m.negatives > 0 }

func (m *LogisticModel) featuresOf(o *store.Observation) []string {
	if m.feats == nil {
		return Features(o)
	}
	return m.feats(o)
}

// Score returns the same 0-100 priority contract as Model.Score: the probability
// of being a real finding under a flat prior, plus the features that moved it.
// Without both classes it falls back to the rule's static score.
func (m *LogisticModel) Score(o *store.Observation) Result {
	if !m.Trained() {
		p := float64(o.Score) / 100
		return Result{Priority: o.Score, Prob: p, Trained: false}
	}
	z := m.bias
	contribs := make([]Contribution, 0, 8)
	for _, f := range m.featuresOf(o) {
		w, ok := m.weights[f]
		if !ok || w == 0 {
			continue
		}
		z += w
		contribs = append(contribs, Contribution{Feature: f, Weight: w})
	}
	p := sigmoid(z)
	sort.Slice(contribs, func(i, j int) bool {
		return math.Abs(contribs[i].Weight) > math.Abs(contribs[j].Weight)
	})
	if len(contribs) > 5 {
		contribs = contribs[:5]
	}
	return Result{Priority: int(math.Round(p * 100)), Prob: p, Trained: true, Top: contribs}
}

func logisticFit(obs []*store.Observation, feats featureFn) scorer {
	return trainLogisticWith(obs, feats)
}

func sigmoid(z float64) float64 {
	if z >= 0 {
		return 1 / (1 + math.Exp(-z))
	}
	e := math.Exp(z)
	return e / (1 + e)
}
