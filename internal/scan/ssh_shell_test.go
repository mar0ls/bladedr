package scan

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"bladedr/internal/probe"
)

// shellServer is an SSH server that runs every exec request in a real /bin/sh, with
// the session's stdin, stdout and stderr wired through. The scripts the transport
// sends (cache directory checks, flock, sha256 verification, sudo fallbacks) are
// executed rather than pattern-matched, the way a scan target executes them.
type shellServer struct {
	addr    string
	hostKey ssh.PublicKey
	env     []string

	mu       sync.Mutex
	commands []string
}

func (s *shellServer) ran() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

func newShellServer(t *testing.T, env ...string) *shellServer {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the transport's remote scripts target Linux (flock, sha256sum)")
	}
	for _, tool := range []string{"flock", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &shellServer{addr: ln.Addr().String(), hostKey: signer.PublicKey(), env: env}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn, config)
		}
	}()
	return s
}

func (s *shellServer) serve(nConn net.Conn, config *ssh.ServerConfig) {
	conn, chans, reqs, err := ssh.NewServerConn(nConn, config)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, in, err := nc.Accept()
		if err != nil {
			return
		}
		go s.session(ch, in)
	}
}

func (s *shellServer) session(ch ssh.Channel, in <-chan *ssh.Request) {
	defer ch.Close()
	for req := range in {
		if req.Type != "exec" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		var payload struct{ Command string }
		_ = ssh.Unmarshal(req.Payload, &payload)
		_ = req.Reply(true, nil)
		s.mu.Lock()
		s.commands = append(s.commands, payload.Command)
		s.mu.Unlock()

		cmd := exec.Command("/bin/sh", "-c", payload.Command)
		cmd.Env = append(os.Environ(), s.env...)
		cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
		stdin, _ := cmd.StdinPipe()
		status := uint32(0)
		if err := cmd.Start(); err != nil {
			status = 127
		} else {
			go func() { _, _ = io.Copy(stdin, ch); _ = stdin.Close() }()
			if err := cmd.Wait(); err != nil {
				var exit *exec.ExitError
				status = 1
				if errors.As(err, &exit) {
					status = uint32(exit.ExitCode())
				}
			}
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
		return
	}
}

// fakeProbe is a stand-in probe: a script that prints a minimal scan result naming
// itself, so a test can tell which binary the transport chose and ran.
func fakeProbe(name string) []byte {
	return []byte("#!/bin/sh\nprintf '%s' '{\"schema\":\"test\",\"host\":{\"hostname\":\"" + name + "\"}}'\n")
}

func shellTransport(s *shellServer, user string) *SSHTransport {
	t := NewSSHTransport("test", s.addr, user, []ssh.AuthMethod{ssh.Password("unused")}, nil)
	t.Timeout = 10 * time.Second
	return t
}

func TestRunProbeOverRealShell(t *testing.T) {
	srv := newShellServer(t)
	ctx := context.Background()
	tr := shellTransport(srv, "scanner")
	tr.ProbeBinaries = map[string][]byte{"amd64": fakeProbe("probe-amd64"), "arm64": fakeProbe("probe-arm64")}
	tr.ProbeBinary = fakeProbe("probe-fallback")
	var learned string
	tr.OnLearnHostKey = func(key string) { learned = key }

	res, err := tr.RunProbe(ctx, probe.RuleBundle{}, false)
	if err != nil {
		t.Fatalf("RunProbe: %v\ncommands: %q", err, srv.ran())
	}
	want := "probe-" + runtime.GOARCH
	if res.Host.Hostname != want {
		t.Fatalf("ran %q, want the probe for this machine (%s)", res.Host.Hostname, want)
	}
	if learned == "" || learned != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.hostKey))) {
		t.Fatalf("first contact did not report the host key for pinning: %q", learned)
	}

	// Second scan, key pinned: same host key passes and the cached probe is not
	// uploaded again.
	tr.ExpectedHostKey = learned
	uploadsBefore := countUploads(srv.ran())
	if _, err := tr.RunProbe(ctx, probe.RuleBundle{}, false); err != nil {
		t.Fatalf("pinned RunProbe: %v", err)
	}
	if got := countUploads(srv.ran()) - uploadsBefore; got != 0 {
		t.Fatalf("cached probe uploaded again (%d uploads)", got)
	}
	for _, c := range srv.ran() {
		if strings.Contains(c, "rules-") && strings.HasPrefix(c, "rm -f ") {
			return // the per-scan rule bundle is removed
		}
	}
	t.Fatal("rule bundle not removed after the scan")
}

func countUploads(cmds []string) int {
	n := 0
	for _, c := range cmds {
		if strings.HasPrefix(c, "cat > "+probeCacheDir+"/probe-") {
			n++
		}
	}
	return n
}

func TestRunProbeRefusesAChangedHostKey(t *testing.T) {
	srv := newShellServer(t)
	other := newShellServer(t)
	tr := shellTransport(srv, "scanner")
	tr.ProbeBinary = fakeProbe("x")
	tr.ExpectedHostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(other.hostKey)))
	if _, err := tr.RunProbe(context.Background(), probe.RuleBundle{}, false); err == nil {
		t.Fatal("scan ran against a host whose key does not match the pinned one")
	}
	if len(srv.ran()) != 0 {
		t.Fatalf("commands reached a host with the wrong key: %q", srv.ran())
	}
}

func TestRunProbeReportsAProbeThatFails(t *testing.T) {
	srv := newShellServer(t)
	tr := shellTransport(srv, "scanner")
	tr.ProbeBinary = []byte("#!/bin/sh\necho broken >&2\nexit 3\n")
	if _, err := tr.RunProbe(context.Background(), probe.RuleBundle{}, false); err == nil {
		t.Fatal("a probe that exited 3 produced a scan")
	}
	tr.ProbeBinary = []byte("#!/bin/sh\necho not-json\n")
	if _, err := tr.RunProbe(context.Background(), probe.RuleBundle{}, false); err == nil || !strings.Contains(err.Error(), "parse probe output") {
		t.Fatalf("garbage output: %v", err)
	}
}

func TestRemoteArchOverRealShell(t *testing.T) {
	srv := newShellServer(t)
	arch, err := shellTransport(srv, "scanner").RemoteArch(context.Background())
	if err != nil || arch != runtime.GOARCH {
		t.Fatalf("RemoteArch = %q, %v; want %q", arch, err, runtime.GOARCH)
	}
}

// stubs puts fake docker, systemctl and pkill first on PATH. docker prints dockerOut
// and exits with dockerExit for `docker ps`, and succeeds for anything else.
func stubs(t *testing.T, dockerOut string, dockerExit int) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("docker", `[ "$1" = ps ] || exit 0
printf '%s' '`+dockerOut+`'
exit `+string(rune('0'+dockerExit)))
	write("systemctl", "exit 0")
	write("pkill", "exit 1")
	return "PATH=" + dir + ":" + os.Getenv("PATH")
}

// The SSH user is "root" so asRoot runs the script as is, under the stubbed PATH; the
// sudo variants are covered by TestAsRootUsesPasswordlessSudo.
func TestStopSensorOverRealShell(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		dockerOut  string
		dockerExit int
		wantErr    string
	}{
		{"stopped", "", 0, ""},
		{"still running", "abc123\n", 0, "teardown incomplete"},
		{"docker refuses", "", 1, "cannot query docker"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newShellServer(t, stubs(t, tc.dockerOut, tc.dockerExit))
			err := shellTransport(srv, "root").StopSensor(ctx, "")
			if tc.wantErr == "" && err != nil {
				t.Fatalf("StopSensor: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
