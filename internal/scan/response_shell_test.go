package scan

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"bladedr/internal/store"
)

// An approved kill_process goes through the queue, the pinned transport and a real
// shell, and ends a real process; a mismatched executable leaves it alone.
func TestResponseQueueKillsAProcessOverRealShell(t *testing.T) {
	srv := newShellServer(t)
	ctx := context.Background()

	victim := exec.Command("sleep", "300")
	if err := victim.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- victim.Wait() }()
	t.Cleanup(func() { _ = victim.Process.Kill() })
	exe, err := os.Readlink("/proc/" + strconv.Itoa(victim.Process.Pid) + "/exe")
	if err != nil {
		t.Fatal(err)
	}

	st := store.NewMemory()
	host := &store.Host{Hostname: "h", PrimaryIP: "127.0.0.1", SSHPort: 22, Mode: store.ModeScanOnly, Status: store.StatusOnline}
	if err := st.CreateHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	runner := &Runner{Store: st, NewSensorTransport: func(*store.Host) (*SSHTransport, string, error) {
		return shellTransport(srv, "root"), "", nil
	}}
	queue := &ResponseQueue{Store: st, Runner: runner, Timeout: 20 * time.Second}

	submit := func(expected string) *store.ResponseAction {
		a := &store.ResponseAction{HostID: host.ID, Playbook: PlaybookKillProcess, Status: store.ResponsePending,
			Params: map[string]string{"pid": strconv.Itoa(victim.Process.Pid), "expected_exe": expected}, RequestedBy: "alice"}
		if err := st.CreateResponseAction(ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := st.ApproveResponseAction(ctx, a.ID, "bob"); err != nil {
			t.Fatal(err)
		}
		if worked, err := queue.RunOne(ctx); !worked || err != nil {
			t.Fatalf("RunOne = %v, %v", worked, err)
		}
		got, err := st.GetResponseAction(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	refused := submit("/usr/bin/not-sleep")
	if refused.Status != store.ResponseFailed || !strings.Contains(refused.Error, "executable mismatch") {
		t.Fatalf("mismatched executable: %s %q", refused.Status, refused.Error)
	}
	if err := victim.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatal("the process was killed despite the executable mismatch")
	}

	done := submit(exe)
	if done.Status != store.ResponseSucceeded || !strings.Contains(done.Output, "SIGTERM sent") {
		t.Fatalf("kill: %s %q %q", done.Status, done.Output, done.Error)
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the process survived an approved kill_process")
	}

	if worked, err := queue.RunOne(ctx); worked || err != nil {
		t.Fatalf("an empty queue did work: %v %v", worked, err)
	}
}
