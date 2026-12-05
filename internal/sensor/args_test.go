package sensor

import (
	"fmt"
	"strings"
	"testing"

	"bladedr/internal/store"
)

// Argument shapes as Tetragon 1.7.0 exported them on a 6.12 kernel.
func hit(binary, args string) string {
	return `{"process_kprobe":{"process":{"pid":1,"uid":0,"binary":"` + binary + `"},"function_name":"f","policy_name":"p","args":` + args + `}}`
}

func collect(t *testing.T, lines ...string) []*store.Observation {
	t.Helper()
	var got []*store.Observation
	if err := Stream(strings.NewReader(strings.Join(lines, "\n")), nil, "h", func(o *store.Observation) { got = append(got, o) }); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestPolicyArgumentsBecomeEvidenceAndTarget(t *testing.T) {
	got := collect(t,
		hit("/usr/bin/dash", `[{"linux_binprm_arg":{"path":"/tmp/dropped-a","permission":"-rwxr-xr-x"}}]`),
		hit("/usr/bin/dash", `[{"linux_binprm_arg":{"path":"/tmp/dropped-b","permission":"-rwxr-xr-x"}}]`),
		hit("/usr/bin/cat", `[{"file_arg":{"path":"/etc/shadow","permission":"-rw-r-----"}},{"int_arg":4}]`),
		hit("/usr/bin/bash", `[{"sock_arg":{"family":"AF_INET","saddr":"10.0.0.1","daddr":"10.0.0.2","sport":42474,"dport":4444}}]`),
		hit("/usr/bin/bash", `[{"sock_arg":{"family":"AF_INET","saddr":"10.0.0.1","daddr":"10.0.0.2","sport":50000,"dport":4444}}]`),
		hit("/usr/bin/gdb", `[{"int_arg":16},{"int_arg":1234}]`),
	)
	want := []string{"p|/usr/bin/dash|/tmp/dropped-a", "p|/usr/bin/dash|/tmp/dropped-b", "p|/usr/bin/cat|/etc/shadow",
		"p|/usr/bin/bash|10.0.0.2:4444", "p|/usr/bin/bash|10.0.0.2:4444", "p|/usr/bin/gdb"}
	for i, w := range want {
		if got[i].DedupKey != w {
			t.Errorf("hit %d: dedup %q, want %q", i, got[i].DedupKey, w)
		}
	}
	if got[2].Evidence["target"] != "/etc/shadow" || fmt.Sprint(got[2].Evidence["policy_args"]) != "[/etc/shadow 4]" {
		t.Errorf("evidence: %v", got[2].Evidence)
	}
	if _, ok := got[5].Evidence["target"]; ok {
		t.Errorf("numbers are not a target: %v", got[5].Evidence)
	}
}

func TestTargetsPerProgramAreBounded(t *testing.T) {
	var lines []string
	for i := 0; i < maxTargets+20; i++ {
		lines = append(lines, hit("/usr/bin/x", fmt.Sprintf(`[{"file_arg":{"path":"/tmp/%d"}}]`, i)))
	}
	lines = append(lines, hit("/usr/bin/x", `[{"file_arg":{"path":"/tmp/0"}}]`))
	keys := map[string]bool{}
	got := collect(t, lines...)
	for _, o := range got {
		keys[o.DedupKey] = true
	}
	if len(keys) != maxTargets+1 {
		t.Errorf("%d distinct findings, want %d", len(keys), maxTargets+1)
	}
	if got[len(got)-1].DedupKey != "p|/usr/bin/x|/tmp/0" {
		t.Errorf("a known target must keep its own finding: %s", got[len(got)-1].DedupKey)
	}
}

func TestTrackedProgramsAreBounded(t *testing.T) {
	var lines []string
	for i := 0; i < maxPrograms+5; i++ {
		lines = append(lines, hit(fmt.Sprintf("/tmp/bin%d", i), `[{"file_arg":{"path":"/etc/shadow"}}]`))
	}
	got := collect(t, lines...)
	if k := got[maxPrograms-1].DedupKey; k != fmt.Sprintf("p|/tmp/bin%d|/etc/shadow", maxPrograms-1) {
		t.Errorf("last tracked program lost its target: %s", k)
	}
	if k := got[maxPrograms].DedupKey; k != fmt.Sprintf("p|/tmp/bin%d|(more targets)", maxPrograms) {
		t.Errorf("program past the bound: %s", k)
	}
}

func TestLongArgumentsAreClippedOnARuneBoundary(t *testing.T) {
	got := collect(t, hit("/b", `[{"string_arg":"/`+strings.Repeat("ą", 600)+`"}]`))
	target := got[0].Evidence["target"].(string)
	if len(target) > maxArgBytes || !strings.HasSuffix(target, "ą") {
		t.Errorf("len %d, tail %q", len(target), target[len(target)-4:])
	}
}
