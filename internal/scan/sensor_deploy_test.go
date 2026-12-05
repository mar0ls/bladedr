package scan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"bladedr/internal/auth"
	"bladedr/internal/store"
)

// The deploy script writes /opt/bladedr and /etc/systemd/system, so this runs only
// where that is harmless: as root in a throwaway container, and only when asked.
//
//	docker run --rm -v "$PWD":/src -w /src golang:1.26 \
//	  sh -c 'apt-get update -qq && apt-get install -qq util-linux >/dev/null; BLADEDR_TEST_SENSOR_DEPLOY=1 go test -run SensorDeploy ./internal/scan/'
const sensorDeployEnv = "BLADEDR_TEST_SENSOR_DEPLOY"

func policyBundle(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	files := map[string]string{
		"exec-tmp.yaml":       "kind: TracingPolicy\nmetadata:\n  name: exec-tmp\n",
		"cve-2099-0001.yaml":  "kind: TracingPolicy\nmetadata:\n  name: cve\n",
		"missing-symbol.yaml": "spec:\n  kprobes:\n  - call: \"bladedr_no_such_kernel_symbol\"\n",
	}
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// recordingStubs is stubs() with a docker and systemctl that append their arguments
// to a log, so the test can see what the deploy script asked of them.
func recordingStubs(t *testing.T) (env, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls.log")
	for _, name := range []string{"docker", "systemctl"} {
		body := "#!/bin/sh\necho \"" + name + " $*\" >> " + log + "\n[ \"$1\" = ps ] && exit 0\nexit 0\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "pkill"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return "PATH=" + dir + ":" + os.Getenv("PATH"), log
}

func TestSensorDeployEnableAndDisable(t *testing.T) {
	if os.Getenv(sensorDeployEnv) != "1" || os.Geteuid() != 0 {
		t.Skipf("set %s=1 and run as root in a throwaway container", sensorDeployEnv)
	}
	env, calls := recordingStubs(t)
	srv := newShellServer(t, env)
	ctx := context.Background()
	st := store.NewMemory()
	// Recorded as the wrong architecture on purpose: the deploy must ask the host.
	wrong := map[string]string{"amd64": "arm64", "arm64": "amd64"}[runtime.GOARCH]
	host := &store.Host{Hostname: "sensor-host", PrimaryIP: "127.0.0.1", SSHPort: 22, Arch: wrong,
		Mode: store.ModeScanOnly, Status: store.StatusOnline}
	if err := st.CreateHost(ctx, host); err != nil {
		t.Fatal(err)
	}
	r := &Runner{
		Store:      st,
		SensorBins: map[string][]byte{"amd64": []byte("sensor-amd64"), "arm64": []byte("sensor-arm64")},
		PolicyTar:  policyBundle(t),
		ServerURL:  "https://10.0.0.2:8389",
		NewSensorTransport: func(*store.Host) (*SSHTransport, string, error) {
			return shellTransport(srv, "root"), "", nil
		},
	}
	if err := r.EnableSensor(ctx, host); err != nil {
		t.Fatalf("EnableSensor: %v\ncommands: %q", err, srv.ran())
	}

	if b, err := os.ReadFile("/opt/bladedr/sensor"); err != nil || string(b) != "sensor-"+runtime.GOARCH {
		t.Fatalf("installed sensor = %q, %v; want the %s build", b, err, runtime.GOARCH)
	}
	got, _ := st.GetHost(ctx, host.ID)
	if got.Mode != store.ModeScanPlusSensor || got.Arch != runtime.GOARCH {
		t.Fatalf("host after enable: mode %s arch %s", got.Mode, got.Arch)
	}
	if _, err := os.Stat("/tmp/.bladedr/sensor-token"); !os.IsNotExist(err) {
		t.Fatalf("the uploaded credential was left in the staging directory: %v", err)
	}
	info, err := os.Stat("/opt/bladedr/sensor.env")
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("sensor.env: %v %v", info, err)
	}
	envFile, _ := os.ReadFile("/opt/bladedr/sensor.env")
	token := strings.TrimPrefix(strings.TrimSpace(string(envFile)), "BLADEDR_INGEST_TOKEN=")
	if ok, _ := st.SensorTokenValid(ctx, host.ID, auth.TokenDigest(token)); !ok {
		t.Fatal("the credential written to the host does not authenticate as that host")
	}
	unit, err := os.ReadFile("/etc/systemd/system/bladedr-sensor.service")
	if err != nil || !strings.Contains(string(unit), "--server https://10.0.0.2:8389 --host-id "+host.ID) {
		t.Fatalf("unit: %s %v", unit, err)
	}
	if _, err := os.Stat("/opt/bladedr/policies/exec-tmp.yaml"); err != nil {
		t.Errorf("policy not installed: %v", err)
	}
	for _, off := range []string{"cve-2099-0001.yaml", "missing-symbol.yaml"} {
		if _, err := os.Stat("/opt/bladedr/off/" + off); err != nil {
			t.Errorf("%s should be set aside: %v", off, err)
		}
	}
	log, _ := os.ReadFile(calls)
	if !strings.Contains(string(log), "docker run -d --name bladedr-tetragon") || !strings.Contains(string(log), "systemctl restart bladedr-sensor") {
		t.Fatalf("deploy did not start Tetragon and the sensor:\n%s", log)
	}

	if err := r.DisableSensor(ctx, got); err != nil {
		t.Fatalf("DisableSensor: %v", err)
	}
	if ok, _ := st.SensorTokenValid(ctx, host.ID, auth.TokenDigest(token)); ok {
		t.Fatal("credential still valid after disable")
	}
	if _, err := os.Stat("/etc/systemd/system/bladedr-sensor.service"); !os.IsNotExist(err) {
		t.Fatalf("unit file left behind: %v", err)
	}
}
