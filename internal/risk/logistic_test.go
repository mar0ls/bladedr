package risk

import (
	"testing"

	"bladedr/internal/store"
)

func shapeObservation(rule, path string, status string) *store.Observation {
	o := obs(rule, "persistence", "high", status)
	o.Evidence = map[string]any{"path": path}
	return o
}

// The challenger must be able to rank two instances of the same rule by the shape
// of the artifact, which is the only question the rule's static score cannot answer.
func TestLogisticModelLearnsInstanceShape(t *testing.T) {
	var data []*store.Observation
	for i := 0; i < 10; i++ {
		data = append(data,
			shapeObservation("same-rule", "/tmp/.agent/payload", store.ObsAcknowledged),
			shapeObservation("same-rule", "/usr/bin/agent", store.ObsFalsePositive),
		)
	}
	m := TrainLogistic(data)
	if !m.Trained() {
		t.Fatal("model with both classes should be trained")
	}

	hidden := shapeObservation("same-rule", "/tmp/.agent/payload", store.ObsOpen)
	benign := shapeObservation("same-rule", "/usr/bin/agent", store.ObsOpen)
	hi, lo := m.Score(hidden), m.Score(benign)
	if hi.Prob <= lo.Prob {
		t.Fatalf("hidden-path instance %.3f did not outrank benign %.3f", hi.Prob, lo.Prob)
	}

	var found bool
	for _, c := range hi.Top {
		if c.Feature == "shape:hidden-path" {
			found = c.Weight > 0
		}
	}
	if !found {
		t.Fatalf("shape:hidden-path is not a positive contribution: %+v", hi.Top)
	}
}

func TestLogisticModelUntrainedFallsBackToStaticScore(t *testing.T) {
	m := TrainLogistic([]*store.Observation{
		shapeObservation("same-rule", "/tmp/.agent/payload", store.ObsAcknowledged),
	})
	o := shapeObservation("same-rule", "/tmp/.agent/payload", store.ObsOpen)
	o.Score = 73
	res := m.Score(o)
	if res.Trained {
		t.Fatal("one-class model reported as trained")
	}
	if res.Priority != 73 || res.Prob != 0.73 {
		t.Fatalf("fallback = priority %d prob %v, want the rule's static score", res.Priority, res.Prob)
	}
}

func TestTrainLogisticDeterministic(t *testing.T) {
	var data []*store.Observation
	for i := 0; i < 20; i++ {
		data = append(data,
			shapeObservation("same-rule", "/tmp/.agent/payload", store.ObsAcknowledged),
			shapeObservation("same-rule", "/usr/bin/agent", store.ObsFalsePositive),
		)
	}
	first, second := TrainLogistic(data), TrainLogistic(data)
	for _, o := range data {
		if a, b := first.Score(o).Prob, second.Score(o).Prob; a != b {
			t.Fatalf("training is not deterministic: %.12f vs %.12f", a, b)
		}
	}
}

// Compare must run both families over the same labelled set, so the two reports
// describe the same rows and the same protocol.
func TestCompareRunsBothModels(t *testing.T) {
	var data []*store.Observation
	for i := 0; i < 40; i++ {
		data = append(data,
			shapeObservation("same-rule", "/tmp/.agent/payload", store.ObsAcknowledged),
			shapeObservation("same-rule", "/usr/bin/agent", store.ObsFalsePositive),
		)
	}
	c := Compare(data)
	if c.NaiveBayes.Labeled != len(data) || c.Logistic.Labeled != len(data) {
		t.Fatalf("labelled counts = NB %d, LR %d, want %d", c.NaiveBayes.Labeled, c.Logistic.Labeled, len(data))
	}
	if c.NaiveBayes.CVRepeats == 0 || c.Logistic.CVRepeats == 0 {
		t.Fatalf("one family was not cross-validated: NB %d repeats, LR %d", c.NaiveBayes.CVRepeats, c.Logistic.CVRepeats)
	}
}
