//go:build linux

package probe

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const sleeperEnv = "BLADEDR_TEST_SLEEPER"

// A copy of this test binary serves as the process whose executable gets deleted.
// /bin/sleep will not do: where it is a uutils multi-call binary it exits if its
// file disappears while it is still starting.
func init() {
	if os.Getenv(sleeperEnv) == "1" {
		fmt.Println("ready")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

// startSleeper runs a private copy of the test binary and returns once its code is
// executing, with the copy's path and contents.
func startSleeper(t *testing.T) (*exec.Cmd, string, []byte) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "sleeper")
	if err := os.WriteFile(exe, data, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), sleeperEnv+"=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("sleeper did not start: %q %v", line, err)
	}
	return cmd, exe, data
}
