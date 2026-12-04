//go:build linux

package scan

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"bladedr/internal/store"
)

// TestKillProcessCommandToleratesDeletedBinary is the regression test for the
// PID-reuse guard refusing to kill exactly the process a deleted-running-binary
// finding flags: readlink -f on /proc/$pid/exe appends " (deleted)" once the
// backing file is gone, which an expected_exe copied from that finding's
// evidence.exe (stored by the probe without the suffix) never carries.
func TestKillProcessCommandToleratesDeletedBinary(t *testing.T) {
	cmd, exe, _ := startSleeper(t)
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}

	r := &Runner{}
	action := &store.ResponseAction{
		Playbook: PlaybookKillProcess,
		DryRun:   true, // the guard runs regardless; dry-run just skips the actual kill
		Params:   map[string]string{"pid": itoa(cmd.Process.Pid), "expected_exe": exe},
	}
	command, err := r.responseCommand(&store.Host{}, action)
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/bin/sh", "-c", command).CombinedOutput()
	if err != nil {
		t.Fatalf("guard refused a deleted binary matching its own (suffix-stripped) path: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "exe="+exe) {
		t.Errorf("output did not report the stripped path: %s", out)
	}
}
