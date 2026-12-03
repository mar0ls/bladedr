package risk

import (
	"testing"

	"bladedr/internal/store"
)

func TestRuleStatsSummariseLabels(t *testing.T) {
	fleetMixed := obs("mixed-rule", "persistence", "high", store.ObsAcknowledged)
	fleetMixed.Score = 70
	fleetMixedNeg := obs("mixed-rule", "persistence", "high", store.ObsFalsePositive)
	fleetMixedNeg.Score = 70
	labOnly := obs("lab-only-rule", "credential", "medium", store.ObsAcknowledged)
	labOnly.Source = sourceLab
	labOnly.ScanID = "lab:technique"
	labOnly.Score = 50

	st := Evaluate([]*store.Observation{fleetMixed, fleetMixedNeg, labOnly})
	if len(st.Rules) != 2 {
		t.Fatalf("rules = %+v, want 2", st.Rules)
	}
	mixed := st.Rules[0]
	if mixed.RuleID != "mixed-rule" || mixed.Labeled != 2 || mixed.Positives != 1 || mixed.Negatives != 1 {
		t.Fatalf("mixed rule = %+v", mixed)
	}
	if mixed.Precision != 0.5 || mixed.FleetLabeled != 2 || mixed.FleetPrecision != 0.5 || mixed.Score != 70 {
		t.Fatalf("mixed rule figures = %+v", mixed)
	}
	lab := st.Rules[1]
	if lab.RuleID != "lab-only-rule" || lab.Labeled != 1 || lab.Positives != 1 || lab.Precision != 1 {
		t.Fatalf("lab rule = %+v", lab)
	}
	if lab.FleetLabeled != 0 || lab.FleetPrecision != 0 || lab.Score != 50 {
		t.Fatalf("lab rule fleet figures = %+v", lab)
	}
	if st.Rules[0].FleetLabeled < st.Rules[1].FleetLabeled {
		t.Fatalf("rules not sorted by fleet labels: %+v", st.Rules)
	}
}

func TestRuleStatsNilWithoutLabels(t *testing.T) {
	st := Evaluate(nil)
	if len(st.Rules) != 0 {
		t.Fatalf("rules = %+v, want none", st.Rules)
	}
}
