package risk

import (
	"testing"

	"bladedr/internal/store"
)

func TestModelSnapshotCarriesCounts(t *testing.T) {
	pos := obs("rule-a", "persistence", "high", store.ObsAcknowledged)
	neg := obs("rule-a", "persistence", "high", store.ObsFalsePositive)
	m := Train([]*store.Observation{pos, neg, pos})
	s := m.Snapshot()
	if s.Format != "bladedr-risk-model" || s.Version != 1 || s.FeatureSchema != FeatureSchema {
		t.Fatalf("metadata = %+v", s)
	}
	if !s.Trained || s.ClassDocs["true_positive"] != 2 || s.ClassDocs["false_positive"] != 1 {
		t.Fatalf("class docs = %+v", s)
	}
	if s.FeatureCounts["true_positive"]["rule:rule-a"] != 2 {
		t.Fatalf("feature counts = %+v", s.FeatureCounts)
	}
	if s.FeatureCounts["false_positive"]["rule:rule-a"] != 1 {
		t.Fatalf("negative feature counts = %+v", s.FeatureCounts)
	}
	if s.Vocab == 0 || s.Alpha != 1 || s.Prior != "flat" {
		t.Fatalf("vocab/alpha/prior = %+v", s)
	}
}

func TestModelSnapshotUntrained(t *testing.T) {
	s := Train(nil).Snapshot()
	if s.Trained || s.ClassDocs["true_positive"] != 0 || s.ClassDocs["false_positive"] != 0 {
		t.Fatalf("untrained snapshot = %+v", s)
	}
}
