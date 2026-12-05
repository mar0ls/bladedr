package scan

import (
	"bytes"
	"strings"
	"testing"
)

func TestGoArch(t *testing.T) {
	for machine, want := range map[string]string{
		"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64", "armv7l": "", "riscv64": "", "": "",
	} {
		if got := GoArch(machine); got != want {
			t.Errorf("GoArch(%q) = %q, want %q", machine, got, want)
		}
	}
}

// A host recorded as amd64 (the old default) that is really arm64 must get the arm64
// probe, not one that fails with "exec format error".
func TestProbeForUsesTheHostsArchitecture(t *testing.T) {
	bins := map[string][]byte{"amd64": []byte("amd64-probe"), "arm64": []byte("arm64-probe")}
	for machine, want := range map[string]string{"aarch64": "arm64-probe", "x86_64": "amd64-probe"} {
		client := sshExecServer(t, func(cmd string) ([]byte, []byte, uint32) {
			if cmd != "uname -m" {
				return nil, []byte("unexpected " + cmd), 1
			}
			return []byte(machine + "\n"), nil, 0
		})
		tr := &SSHTransport{ProbeBinary: bins["amd64"], ProbeBinaries: bins}
		got, err := tr.probeFor(client)
		if err != nil || !bytes.Equal(got, []byte(want)) {
			t.Errorf("%s: probe %q, %v; want %q", machine, got, err, want)
		}
	}
}

func TestProbeForRefusesUnsupportedArchitecture(t *testing.T) {
	client := sshExecServer(t, func(string) ([]byte, []byte, uint32) { return []byte("riscv64\n"), nil, 0 })
	tr := &SSHTransport{ProbeBinary: []byte("amd64-probe"), ProbeBinaries: map[string][]byte{"amd64": []byte("amd64-probe")}}
	if _, err := tr.probeFor(client); err == nil || !strings.Contains(err.Error(), "riscv64") {
		t.Fatalf("err = %v, want an unsupported-architecture error", err)
	}
}

func TestProbeForFallsBackWhenUnameFails(t *testing.T) {
	client := sshExecServer(t, func(string) ([]byte, []byte, uint32) { return nil, []byte("no uname"), 127 })
	tr := &SSHTransport{ProbeBinary: []byte("fallback"), ProbeBinaries: map[string][]byte{"arm64": []byte("arm64-probe")}}
	if got, err := tr.probeFor(client); err != nil || string(got) != "fallback" {
		t.Fatalf("probe %q, %v; want the recorded arch's probe", got, err)
	}
}
