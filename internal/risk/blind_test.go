package risk

import (
	"strings"
	"testing"

	"bladedr/internal/store"
)

func blindShape(rule, path string, status string) *store.Observation {
	o := shapeObservation(rule, path, status)
	o.VerdictBlind = true
	return o
}

// Agreement must be measured only on verdicts recorded without the model's
// ranking; including ranked verdicts would let the model grade its own queue.
func TestEvaluateBlindAgreement(t *testing.T) {
	var data []*store.Observation
	for i := 0; i < 10; i++ {
		data = append(data,
			blindShape("same-rule", "/tmp/.agent/payload", store.ObsAcknowledged),
			blindShape("same-rule", "/usr/bin/agent", store.ObsFalsePositive),
		)
	}
	// Non-blind rows with the same features must not inflate the blind sample.
	for i := 0; i < 10; i++ {
		data = append(data,
			shapeObservation("same-rule", "/tmp/.agent/payload", store.ObsAcknowledged),
			shapeObservation("same-rule", "/usr/bin/agent", store.ObsFalsePositive),
		)
	}

	st := Evaluate(data)
	if st.BlindLabeled != 20 || st.BlindPositives != 10 || st.BlindNegatives != 10 {
		t.Fatalf("blind counts = %d/%d/%d, want 20/10/10", st.BlindLabeled, st.BlindPositives, st.BlindNegatives)
	}
	if st.BlindCVROCAUC < 0.9 {
		t.Fatalf("blind CV ROC AUC = %.3f, want a separable shape", st.BlindCVROCAUC)
	}
	if !strings.Contains(st.BlindReason, "blind verdicts") {
		t.Fatalf("blind reason = %q", st.BlindReason)
	}
}

func TestBlindAgreementWithheldBelowFloor(t *testing.T) {
	var data []*store.Observation
	for i := 0; i < 4; i++ {
		data = append(data,
			blindShape("same-rule", "/tmp/.agent/payload", store.ObsAcknowledged),
			blindShape("same-rule", "/usr/bin/agent", store.ObsFalsePositive),
		)
	}
	st := Evaluate(data)
	if st.BlindLabeled != 8 {
		t.Fatalf("blind labelled = %d, want 8", st.BlindLabeled)
	}
	if st.BlindCVROCAUC != 0 || st.BlindCVBalancedAccuracy != 0 {
		t.Fatalf("agreement reported below the floor: AUC=%.3f balanced=%.3f", st.BlindCVROCAUC, st.BlindCVBalancedAccuracy)
	}
	if !strings.Contains(st.BlindReason, "too small") {
		t.Fatalf("blind reason = %q", st.BlindReason)
	}
}

func TestEvaluateWithoutBlindVerdicts(t *testing.T) {
	var data []*store.Observation
	for i := 0; i < 10; i++ {
		data = append(data,
			shapeObservation("same-rule", "/tmp/.agent/payload", store.ObsAcknowledged),
			shapeObservation("same-rule", "/usr/bin/agent", store.ObsFalsePositive),
		)
	}
	st := Evaluate(data)
	if st.BlindLabeled != 0 {
		t.Fatalf("blind labelled = %d, want 0", st.BlindLabeled)
	}
	if !strings.Contains(st.BlindReason, "no blind verdicts") {
		t.Fatalf("blind reason = %q", st.BlindReason)
	}
}
