package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"bladedr/internal/store"
)

// Configuration is read from the environment once at start. Bad values either fall
// back to a safe default or stop the server; which one is part of the contract, so
// both are tested. log.Fatalf exits the process, so those cases run in a child.

func TestDurationAndCountSettings(t *testing.T) {
	cases := []struct {
		key, value string
		get        func() any
		want       any
	}{
		{"BLADEDR_SCHEDULER_TICK", "", func() any { return schedulerTick() }, 30 * time.Second},
		{"BLADEDR_SCHEDULER_TICK", "10s", func() any { return schedulerTick() }, 10 * time.Second},
		{"BLADEDR_SCHEDULER_TICK", "-1s", func() any { return schedulerTick() }, 30 * time.Second},
		{"BLADEDR_SCAN_TIMEOUT", "garbage", func() any { return scanTimeout() }, 5 * time.Minute},
		{"BLADEDR_SCAN_TIMEOUT", "90s", func() any { return scanTimeout() }, 90 * time.Second},
		{"BLADEDR_SCAN_WORKERS", "16", func() any { return scanWorkers() }, 16},
		{"BLADEDR_SCAN_WORKERS", "0", func() any { return scanWorkers() }, 4},
		{"BLADEDR_SCAN_WORKERS", "500", func() any { return scanWorkers() }, 4},
		{"BLADEDR_EXPORT_WORKERS", "8", func() any { return exportWorkers() }, 8},
		{"BLADEDR_EXPORT_WORKERS", "x", func() any { return exportWorkers() }, 2},
		{"BLADEDR_REOPEN_AFTER", "", func() any { return reopenAfter() }, store.DefaultReopenAfter},
		{"BLADEDR_REOPEN_AFTER", "off", func() any { return reopenAfter() }, time.Duration(0)},
		{"BLADEDR_REOPEN_AFTER", "48h", func() any { return reopenAfter() }, 48 * time.Hour},
		{"BLADEDR_REOPEN_AFTER", "soon", func() any { return reopenAfter() }, store.DefaultReopenAfter},
		{"BLADEDR_RETENTION_SCANS", "", func() any { return retentionDuration("BLADEDR_RETENTION_SCANS") }, time.Duration(0)},
		{"BLADEDR_RETENTION_SCANS", "720h", func() any { return retentionDuration("BLADEDR_RETENTION_SCANS") }, 720 * time.Hour},
		{"BLADEDR_X_FLAG", "TRUE", func() any { return envBool("BLADEDR_X_FLAG") }, true},
		{"BLADEDR_X_FLAG", "yes", func() any { return envBool("BLADEDR_X_FLAG") }, false},
		{"BLADEDR_X_VALUE", "", func() any { return env("BLADEDR_X_VALUE", "def") }, "def"},
	}
	for _, tc := range cases {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if got := tc.get(); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTrustedProxiesAcceptsBareAddresses(t *testing.T) {
	t.Setenv("BLADEDR_TRUSTED_PROXY_CIDRS", " 10.0.0.0/8, 192.0.2.7 ,2001:db8::1,")
	nets := trustedProxies()
	var got []string
	for _, n := range nets {
		got = append(got, n.String())
	}
	want := []string{"10.0.0.0/8", "192.0.2.7/32", "2001:db8::1/128"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v, want %v", got, want)
	}
	t.Setenv("BLADEDR_TRUSTED_PROXY_CIDRS", "")
	if trustedProxies() != nil {
		t.Fatal("empty setting must trust no proxy")
	}
}

func TestTrustedOrigins(t *testing.T) {
	t.Setenv("BLADEDR_TRUSTED_ORIGINS", "https://edr.example, https://edr.example:8443")
	if got := trustedOrigins(); len(got) != 2 || got[1] != "https://edr.example:8443" {
		t.Fatalf("got %v", got)
	}
}

func TestBinariesAndPolicyBundleLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	t.Setenv("BLADEDR_PROBE_LINUX_AMD64", write("probe-amd64", "pa"))
	t.Setenv("BLADEDR_PROBE_LINUX_ARM64", "")
	t.Setenv("BLADEDR_SENSOR_LINUX_ARM64", write("sensor-arm64", "sa"))
	t.Setenv("BLADEDR_SENSOR_LINUX_AMD64", "")
	if bins := loadProbeBinaries(); len(bins) != 1 || string(bins["amd64"]) != "pa" {
		t.Fatalf("probes: %v", bins)
	}
	if bins := loadSensorBinaries(); len(bins) != 1 || string(bins["arm64"]) != "sa" {
		t.Fatalf("sensors: %v", bins)
	}

	policies := filepath.Join(dir, "policies")
	if err := os.MkdirAll(filepath.Join(policies, "nested.yaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"exec.yaml": "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: exec\n",
		"own.yml":   "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: own\n",
		"README.md": "not a policy",
	} {
		if err := os.WriteFile(filepath.Join(policies, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("BLADEDR_POLICY_DIR", policies)
	names := tarNames(t, loadPolicyTar())
	if strings.Join(names, ",") != "exec.yaml,own.yml" {
		t.Fatalf("bundle holds %v; want every .yml/.yaml file and nothing else", names)
	}
	if meta := loadPolicyMeta(); len(meta) != 2 {
		t.Fatalf("policy catalog: %+v", meta)
	}

	t.Setenv("BLADEDR_POLICY_DIR", "")
	if loadPolicyTar() != nil || loadPolicyMeta() != nil {
		t.Fatal("no policy dir must mean no bundle and no catalog")
	}
}

func tarNames(t *testing.T, b []byte) []string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
	}
	sort.Strings(names)
	return names
}

func TestLoadRulesFromDirectory(t *testing.T) {
	t.Setenv("BLADEDR_RULES_DIR", "")
	builtin, err := loadRules()
	if err != nil || len(builtin) < 50 {
		t.Fatalf("builtin rules: %d %v", len(builtin), err)
	}
	t.Setenv("BLADEDR_RULES_DIR", t.TempDir())
	if rs, err := loadRules(); err != nil || len(rs) != 0 {
		t.Fatalf("empty rule dir: %d %v", len(rs), err)
	}
}

// fatalCase runs in the child: it calls the function named by the parent and must
// exit before returning.
func TestFatalConfigChild(t *testing.T) {
	switch os.Getenv("BLADEDR_FATAL_CASE") {
	case "":
		t.Skip("run by TestBadConfigurationStopsTheServer")
	case "proxies":
		trustedProxies()
	case "origins":
		trustedOrigins()
	case "retention":
		retentionDuration("BLADEDR_RETENTION_AUDIT")
	case "probe":
		loadProbeBinaries()
	case "nodekey":
		openCrypto()
	}
	os.Exit(0) // reached only if the function did not stop the process
}

func TestBadConfigurationStopsTheServer(t *testing.T) {
	cases := []struct{ name, fn, env, wantLog string }{
		{"bad proxy", "proxies", "BLADEDR_TRUSTED_PROXY_CIDRS=10.0.0.0/33", "BLADEDR_TRUSTED_PROXY_CIDRS"},
		{"bad proxy address", "proxies", "BLADEDR_TRUSTED_PROXY_CIDRS=proxy.local", "invalid IP"},
		{"origin with a path", "origins", "BLADEDR_TRUSTED_ORIGINS=https://edr.example/ui", "BLADEDR_TRUSTED_ORIGINS"},
		{"retention below an hour", "retention", "BLADEDR_RETENTION_AUDIT=30m", "at least 1h"},
		{"missing probe file", "probe", "BLADEDR_PROBE_LINUX_AMD64=/nonexistent/probe", "BLADEDR_PROBE_LINUX_AMD64"},
		{"corrupt node key", "nodekey", "BLADEDR_NODE_KEY=not-a-key", "BLADEDR_NODE_KEY"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestFatalConfigChild$")
			cmd.Env = append(os.Environ(), "BLADEDR_FATAL_CASE="+tc.fn, tc.env)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("server would have started with %s:\n%s", tc.env, out)
			}
			if !strings.Contains(string(out), tc.wantLog) {
				t.Fatalf("exit without naming the setting %q:\n%s", tc.wantLog, out)
			}
		})
	}
}

// A node key pasted together with the comment older -keygen printed after it, as
// systemd's EnvironmentFile hands it over, still loads.
func TestNodeKeyIgnoresTrailingComment(t *testing.T) {
	child := exec.Command(os.Args[0], "-test.run=^TestKeygenChild$")
	child.Env = append(os.Environ(), "BLADEDR_KEYGEN_CHILD=1")
	out, err := child.Output()
	if err != nil {
		t.Fatal(err)
	}
	var key string
	for line := range strings.SplitSeq(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "BLADEDR_NODE_KEY="); ok {
			key = v
		}
	}
	if key == "" || strings.ContainsAny(key, " #") {
		t.Fatalf("keygen line is not paste-safe: %q", out)
	}
	t.Setenv("BLADEDR_NODE_KEY", key+"   # private (node) — keep secret")
	if c := openCrypto(); c == nil || !c.CanOpen() {
		t.Fatal("key with a trailing comment did not load")
	}
}

func TestKeygenChild(t *testing.T) {
	if os.Getenv("BLADEDR_KEYGEN_CHILD") == "" {
		t.Skip("run by TestNodeKeyIgnoresTrailingComment")
	}
	os.Args = []string{"bladedr-server", "-keygen"}
	main()
	os.Exit(0)
}
