package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const customRule = `id: custom-tmp-exec
title: "Process runs from /tmp"
category: process
severity: high
score: 70
foreach: processes
when: 'item.exe.startsWith("/tmp/")'
evidence:
  exe: item.exe
dedup: ["item.exe"]
`

// A rule pack directory is how operators ship their own rules
// (BLADEDR_RULES_DIR). Nested files load, other files are ignored, a later
// definition of an id replaces an earlier one, and one broken file fails the load
// with its path rather than silently dropping rules.
func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yaml", customRule)
	write("team/b.yml", strings.Replace(customRule, "custom-tmp-exec", "custom-other", 1)+"---\n"+
		strings.Replace(customRule, `severity: high`, `severity: critical`, 1))
	write("notes.md", "id: not-a-rule\n")

	rs, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 2 || rs[0].ID != "custom-other" || rs[1].ID != "custom-tmp-exec" {
		t.Fatalf("loaded %+v", rs)
	}
	if rs[1].Severity != "critical" {
		t.Fatalf("the later definition of an id must win: %s", rs[1].Severity)
	}

	write("broken.yaml", "id: broken\nseverity: [\n")
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "broken.yaml") {
		t.Fatalf("broken file: %v", err)
	}
	if _, err := LoadDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing directory loaded")
	}
}

func TestMergeBundleAndIndex(t *testing.T) {
	builtin, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	off := false
	victim := builtin[0]
	disabled := victim
	disabled.Enabled = &off
	custom, err := ParseRules([]byte(customRule))
	if err != nil {
		t.Fatal(err)
	}

	merged := Merge(builtin, custom, []Rule{disabled})
	if len(merged) != len(builtin)+1 {
		t.Fatalf("merged %d rules, want %d", len(merged), len(builtin)+1)
	}
	idx := Index(merged)
	if idx[victim.ID].IsEnabled() {
		t.Fatal("a later layer could not disable a builtin rule")
	}
	if _, ok := idx["custom-tmp-exec"]; !ok {
		t.Fatal("custom rule missing from the index")
	}

	enabled := 0
	for _, r := range merged {
		if r.IsEnabled() {
			enabled++
		}
	}
	bundle := BundleFrom(merged)
	if len(bundle.Rules) != enabled || bundle.BundleVersion == "" {
		t.Fatalf("bundle has %d rules, want every enabled one (%d)", len(bundle.Rules), enabled)
	}
	for _, r := range bundle.Rules {
		if r.ID == victim.ID {
			t.Fatal("a disabled rule was sent to the probe")
		}
	}
	if _, err := NewEngineFromBundle(bundle); err != nil {
		t.Fatalf("the merged bundle does not compile: %v", err)
	}
}

func TestValidateRule(t *testing.T) {
	good, err := ParseRules([]byte(customRule))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateRule(good[0]); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	bad := good[0]
	bad.When = `item.exe.startsWith(`
	if err := ValidateRule(bad); err == nil {
		t.Fatal("a CEL syntax error passed validation")
	}
	bad = good[0]
	bad.Severity = "urgent"
	if err := ValidateRule(bad); err == nil {
		t.Fatal("an unknown severity passed validation")
	}
	bad = good[0]
	bad.ID = ""
	if err := ValidateRule(bad); err == nil {
		t.Fatal("a rule without an id passed validation")
	}
}
