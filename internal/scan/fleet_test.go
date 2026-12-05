package scan

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"bladedr/internal/rules"
	"bladedr/internal/store"
)

// fleetProbe reports the host it stands for and one finding, as a real probe would.
// The name is written into the script rather than read from the environment: on a
// runner with passwordless sudo the probe runs under sudo, which resets it.
func fleetProbe(host string) []byte {
	return []byte(`#!/bin/sh
printf '{"schema":"test","probe_version":"fleet","host":{"hostname":"` + host + `","os":"TestOS","kernel":"6.12","arch":"amd64"},"findings":[{"rule_id":"fleet-rule","dedup_key":"` + host + `","evidence":{"host":"` + host + `"}}]}'
`)
}

// The whole agentless path on a fleet: a schedule over every host enqueues one job
// each, a pool of workers drains the queue concurrently over SSH into real shells
// (all sharing one /tmp/.bladedr, so the cache and scan lock are contended), and
// every reachable host ends up online with its finding. Unreachable hosts are marked
// so and do not hold up the rest.
func TestScheduledFleetScanOverSSH(t *testing.T) {
	const reachable, unreachable = 24, 3
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st := store.NewMemory()

	addrs := map[string]string{}
	for i := range reachable + unreachable {
		name := fmt.Sprintf("fleet-%02d", i)
		addr := "127.0.0.1:1" // nothing listens on port 1
		if i < reachable {
			addr = newShellServer(t).addr
		}
		h := &store.Host{Hostname: name, PrimaryIP: "127.0.0.1", SSHPort: 22, Mode: store.ModeScanOnly, Status: store.StatusPending}
		if err := st.CreateHost(ctx, h); err != nil {
			t.Fatal(err)
		}
		addrs[h.ID] = addr
	}

	runner := &Runner{
		Store: st,
		LoadRules: func(context.Context) ([]rules.Rule, error) {
			return []rules.Rule{{ID: "fleet-rule", Title: "fleet finding", Category: "process", Severity: "high", Score: 70, When: "true"}}, nil
		},
		NewTransport: func(h *store.Host) (Transport, error) {
			tr := NewSSHTransport(h.Hostname, addrs[h.ID], "scanner", []ssh.AuthMethod{ssh.Password("x")}, fleetProbe(h.Hostname))
			tr.Timeout = 5 * time.Second
			return tr, nil
		},
	}
	var logMu sync.Mutex
	var logs []string
	logf := func(f string, a ...any) { logMu.Lock(); logs = append(logs, fmt.Sprintf(f, a...)); logMu.Unlock() }
	queue := &Queue{Store: st, Runner: runner, Workers: 6, PollInterval: 20 * time.Millisecond, ScanTimeout: 60 * time.Second, Logf: logf}
	if err := st.CreateSchedule(ctx, &store.Schedule{Name: "fleet", IntervalS: 3600, Enabled: true, NextRun: time.Now().UTC().Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	sched := &Scheduler{Store: st, Queue: queue, Tick: 20 * time.Millisecond, Logf: logf}

	start := time.Now()
	go sched.Run(ctx)
	go queue.Run(ctx)

	for {
		hosts, _ := st.ListHosts(ctx)
		online, down := 0, 0
		for _, h := range hosts {
			switch h.Status {
			case store.StatusOnline:
				online++
			case store.StatusUnreachable:
				down++
			}
		}
		if online == reachable && down == unreachable {
			break
		}
		if ctx.Err() != nil {
			logMu.Lock()
			defer logMu.Unlock()
			t.Fatalf("online %d/%d, unreachable %d/%d after %s\nlogs:\n%s", online, reachable, down, unreachable, time.Since(start), strings.Join(logs, "\n"))
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("%d hosts scanned over SSH by %d workers in %s", reachable, queue.Workers, time.Since(start).Round(time.Millisecond))

	for id, addr := range addrs {
		h, _ := st.GetHost(ctx, id)
		if addr == "127.0.0.1:1" {
			continue
		}
		if h.OSName != "TestOS" || h.Kernel != "6.12" || h.LastSeen == nil {
			t.Errorf("%s: inventory not recorded: os %q kernel %q", h.Hostname, h.OSName, h.Kernel)
		}
		obs, err := st.ListObservations(ctx, store.ObservationFilter{HostID: id})
		if err != nil || len(obs) != 1 || obs[0].Title != "fleet finding" || obs[0].Evidence["host"] != h.Hostname {
			t.Errorf("%s: observations %+v %v", h.Hostname, obs, err)
		}
	}
	// One schedule fire means one job per host, not one per tick.
	jobs, _ := st.ListScanJobs(ctx, "", 0)
	perHost := map[string]int{}
	for _, j := range jobs {
		perHost[j.HostID]++
	}
	for id, n := range perHost {
		if n != 1 {
			t.Errorf("host %s has %d jobs", id, n)
		}
	}
	if len(perHost) != reachable+unreachable {
		t.Errorf("%d hosts got a job, want %d", len(perHost), reachable+unreachable)
	}
}
