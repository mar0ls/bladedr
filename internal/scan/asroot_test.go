package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A key credential carries no sudo password, so response actions and the sensor have to
// find passwordless sudo themselves. They used to run unprivileged and fail.
func TestAsRootUsesPasswordlessSudo(t *testing.T) {
	dir := t.TempDir()
	run := func(user, sudo string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "sudo"), []byte(sudo), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd, stdin := (&SSHTransport{User: user}).asRoot("", `who="${AS:-self}"; echo "ran as $who"`)
		c := exec.Command("/bin/sh", "-c", cmd)
		c.Stdin = stdin
		c.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	allowed := "#!/bin/sh\n[ \"$2\" = \"-l\" ] && exit 0\nshift\nAS=root exec \"$@\"\n"
	denied := "#!/bin/sh\nexit 1\n"
	if got := run("scan", allowed); got != "ran as root" {
		t.Errorf("with passwordless sudo: %q", got)
	}
	if got := run("scan", denied); got != "ran as self" {
		t.Errorf("without sudo: %q", got)
	}
	if got := run("root", denied); got != "ran as self" {
		t.Errorf("root account must not call sudo: %q", got)
	}
}
