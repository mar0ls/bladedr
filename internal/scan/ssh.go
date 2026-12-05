package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"bladedr/internal/probe"
	"golang.org/x/crypto/ssh"
)

// SSHTransport uploads the probe binary + rule bundle to a remote host over SSH,
// runs the probe once and captures stdout. The binary cache and scan lock remain;
// per-scan bundles and privileged temporary copies are removed on normal exit.
type SSHTransport struct {
	Addr string // host:port
	User string
	Auth []ssh.AuthMethod
	// ExpectedHostKey, if set, is the pinned host key (authorized_keys line). The
	// handshake fails on mismatch (MITM protection). If empty, the first observed
	// key is accepted (TOFU) and reported via OnLearnHostKey for pinning.
	ExpectedHostKey string
	OnLearnHostKey  func(key string)
	ProbeBinary     []byte // statically-linked probe for the target arch
	// ProbeBinaries, when set, holds a probe per architecture (amd64, arm64). RunProbe
	// then asks the host for its architecture and runs the matching one, so a host
	// recorded with the wrong arch, or none, still scans. ProbeBinary is the fallback
	// when the host does not answer.
	ProbeBinaries map[string][]byte
	Timeout       time.Duration
	// SudoPassword is the account's password when it authenticates with one; it lets a
	// non-root account run the probe via `sudo -S`. Empty means try passwordless sudo.
	SudoPassword string
}

func NewSSHTransport(host, ipPort string, user string, auth []ssh.AuthMethod, probeBin []byte) *SSHTransport {
	return &SSHTransport{
		Addr:        ipPort,
		User:        user,
		Auth:        auth,
		ProbeBinary: probeBin,
		Timeout:     30 * time.Second,
	}
}

// AuthFor builds SSH auth methods from a credential's type and decrypted secret.
func AuthFor(authType, secret string) ([]ssh.AuthMethod, error) {
	switch authType {
	case "ssh_key":
		signer, err := ssh.ParsePrivateKey([]byte(secret))
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	case "password":
		// Offer both the "password" method and "keyboard-interactive" (answering
		// every prompt with the password) — many PAM-backed sshd configs only
		// accept the latter, where a plain ssh.Password fails with "[none]".
		ki := ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range ans {
				ans[i] = secret
			}
			return ans, nil
		})
		return []ssh.AuthMethod{ssh.Password(secret), ki}, nil
	default:
		return nil, fmt.Errorf("unsupported auth type %q over SSH", authType)
	}
}

// hostKeyCallback enforces pinning (when ExpectedHostKey is set) or trust-on-
// first-use (when empty), mirroring Sandfly's host-key verification.
func (t *SSHTransport) hostKeyCallback(_ string, _ net.Addr, key ssh.PublicKey) error {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	if t.ExpectedHostKey == "" {
		if t.OnLearnHostKey != nil {
			t.OnLearnHostKey(line)
		}
		return nil
	}
	if subtle.ConstantTimeCompare([]byte(line), []byte(t.ExpectedHostKey)) == 1 {
		return nil
	}
	return fmt.Errorf("host key mismatch for %s (possible MITM); pinned=%q got=%q", t.Addr, t.ExpectedHostKey, line)
}

const probeCacheDir = "/tmp/.bladedr"

// cacheDirScript prepares the staging directory and refuses to continue unless it is
// mode 0700 and owned by the scan account. /tmp is world-writable and the probe path
// is content-addressed from a public artifact, so without this any local user can
// pre-create the directory, plant a binary at the predictable path and have the next
// scan execute it as the scan account — usually root.
//
// mkdir -p won't chmod a directory that already exists, so the mode gets its own
// check. ls -ld doesn't dereference, which is what catches a symlink parked at the
// cache path; -n prints uids numerically because the owner may not resolve to a name.
//
// The mode is matched with one optional suffix, not compared literally: ls appends '.'
// for an SELinux context and '+' for an ACL, so `drwx------.` is what a correct directory
// looks like on Rocky 10.2 (verified) and a literal comparison locks out the whole RHEL
// family. Only the suffix is tolerated — an ACL that grants real access shows up as a
// changed group field (the ACL mask, e.g. `drwxr-----+`) and is refused on its mode.
func cacheDirScript(dir string) string {
	d := shellArg(dir)
	return `set -u
d=` + d + `
mkdir -p -m 0700 "$d" 2>/dev/null || true
[ -e "$d" ] || { echo "staging dir $d could not be created" >&2; exit 1; }
set -- $(ls -ldn "$d")
case "$1" in
  drwx------|drwx------[.+]) ;;
  *) echo "staging dir $d has unsafe mode $1; refusing" >&2; exit 1 ;;
esac
[ "$3" = "$(id -u)" ] || { echo "staging dir $d is owned by uid $3, not $(id -u); refusing" >&2; exit 1; }`
}

// probeCached reports whether the cached probe is byte-identical to the binary we are
// about to run. The old size check was not enough: any same-length substitute passed
// it. An entry we can't verify — no sha256sum on the host, unreadable file — counts as
// a miss and gets re-uploaded, so an unusual host costs an upload instead of trust.
func (t *SSHTransport) probeCached(client *ssh.Client, path, digest string) bool {
	out, err := run(client, "sha256sum "+path+" 2>/dev/null", nil)
	if err != nil {
		return false
	}
	fields := strings.Fields(string(out))
	return len(fields) > 0 && fields[0] == digest
}

// probeFor picks the probe for the host's architecture as `uname -m` reports it.
func (t *SSHTransport) probeFor(client *ssh.Client) ([]byte, error) {
	if len(t.ProbeBinaries) == 0 {
		return t.ProbeBinary, nil
	}
	out, err := run(client, "uname -m", nil)
	if err != nil {
		if t.ProbeBinary == nil {
			return nil, fmt.Errorf("detect host architecture: %w", err)
		}
		return t.ProbeBinary, nil
	}
	machine := strings.TrimSpace(string(out))
	arch := GoArch(machine)
	if bin := t.ProbeBinaries[arch]; bin != nil {
		return bin, nil
	}
	if arch == "" {
		return nil, fmt.Errorf("host architecture %q is not supported (amd64 and arm64 are)", machine)
	}
	return nil, fmt.Errorf("no probe binary configured for arch %q (set BLADEDR_PROBE_LINUX_%s)", arch, strings.ToUpper(arch))
}

// RemoteArch asks the host for its architecture and returns it as Go names it
// (amd64, arm64), or "" when it is neither.
func (t *SSHTransport) RemoteArch(ctx context.Context) (string, error) {
	client, err := t.dial(ctx)
	if err != nil {
		return "", err
	}
	defer client.Close()
	out, err := run(client, "uname -m", nil)
	if err != nil {
		return "", fmt.Errorf("uname -m: %w", err)
	}
	return GoArch(strings.TrimSpace(string(out))), nil
}

// GoArch maps a `uname -m` machine name to the Go architecture bladedr builds for.
func GoArch(machine string) string {
	switch machine {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	}
	return ""
}

func (t *SSHTransport) RunProbe(ctx context.Context, bundle probe.RuleBundle, emitSnapshot bool) (probe.ScanResult, error) {
	var res probe.ScanResult

	cfg := &ssh.ClientConfig{
		User:            t.User,
		Auth:            t.Auth,
		HostKeyCallback: t.hostKeyCallback,
		Timeout:         t.Timeout,
	}
	d := net.Dialer{Timeout: t.Timeout}
	conn, err := d.DialContext(ctx, "tcp", t.Addr)
	if err != nil {
		return res, fmt.Errorf("dial %s: %w", t.Addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, t.Addr, cfg)
	if err != nil {
		return res, fmt.Errorf("ssh handshake: %w", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	// Honor context cancellation/timeout: closing the client aborts any in-flight
	// session, so a host that hangs after connect can't block the scan (or the
	// scheduler) past the scan deadline.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			client.Close()
		case <-stop:
		}
	}()

	probeBin, err := t.probeFor(client)
	if err != nil {
		return res, err
	}

	// Probe caching: the probe binary is content-addressed (sha256) and kept at a
	// stable path, so repeated scheduled scans skip the multi-MB upload entirely.
	// The (small) rule bundle is uploaded per scan since it changes with the active
	// rule set.
	sum := sha256.Sum256(probeBin)
	digest := hex.EncodeToString(sum[:])
	probePath := probeCacheDir + "/probe-" + digest[:12]
	bundlePath := probeCacheDir + "/rules-" + randHex(8) + ".json"
	defer func() { _, _ = run(client, "rm -f "+bundlePath, nil) }()

	if out, err := run(client, cacheDirScript(probeCacheDir), nil); err != nil {
		return res, fmt.Errorf("prepare probe cache: %w (%s)", err, bytes.TrimSpace(out))
	}
	// Best effort: a failure here must never fail the scan.
	_, _ = run(client, pruneStaleProbes(probeCacheDir, "probe-"+digest[:12]), nil)
	if !t.probeCached(client, probePath, digest) {
		// Atomic install: write to a per-upload temp name, then rename over the
		// cached path. Concurrent scans of the same host therefore never execute a
		// half-written probe and never clobber each other's staging file.
		staging := probePath + ".tmp." + randHex(6)
		install := "cat > " + staging + " && chmod 0700 " + staging + " && mv -f " + staging + " " + probePath
		if _, err := run(client, install, bytes.NewReader(probeBin)); err != nil {
			_, _ = run(client, "rm -f "+staging, nil)
			return res, fmt.Errorf("upload probe: %w", err)
		}
	}
	bundleJSON, err := json.Marshal(bundle)
	if err != nil {
		return res, err
	}
	if _, err := run(client, "cat > "+bundlePath, bytes.NewReader(bundleJSON)); err != nil {
		return res, fmt.Errorf("upload bundle: %w", err)
	}

	bundleSum := sha256.Sum256(bundleJSON)
	cmd, cmdStdin := probeCommand(t.User, t.SudoPassword, probePath, digest, bundlePath, hex.EncodeToString(bundleSum[:]), emitSnapshot)
	out, err := run(client, cmd, cmdStdin)
	if err != nil {
		return res, fmt.Errorf("run probe: %w", err)
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return res, fmt.Errorf("parse probe output: %w", err)
	}
	return res, nil
}

// pruneStaleProbes deletes what earlier scans left in the cache: probe binaries of other
// versions (about 16 MB each, one more per upgrade, never reused) and rule bundles or
// staging files from scans that died before cleaning up. Only names this code creates are
// matched, so the sensor staging files that share the directory are untouched.
//
// Anything modified in the last hour is kept. That is the margin for a concurrent scan
// that has just uploaded its probe and is about to run it, or for a second control plane
// on a different version; a binary that is deleted while running keeps running anyway, and
// one that a live scan still needs is simply re-uploaded by its next scan.
func pruneStaleProbes(dir, keep string) string {
	return "find " + shellArg(dir) + " -maxdepth 1 -type f -mmin +60 " +
		`\( -name 'probe-*' -o -name 'rules-*.json' \) ! -name ` + shellArg(keep) + " -delete 2>/dev/null || true"
}

// probeCommand runs the probe as root when the scan account can get there, and as the
// account itself otherwise. Unprivileged, the probe cannot open /dev/kmsg or read other
// users' processes, so the scan comes back partial — while the poligon, which runs the
// probe under sudo, trains the risk model on what a root probe sees.
//
// Escalation is attempted, never required: an account without sudo rights still gets
// the unprivileged scan it got before. `sudo -l sh` asks whether escalation is allowed
// without running anything, so an account outside sudoers doesn't log an incident on
// every scheduled scan.
//
// When a password is needed, probeCommand returns it as a second value instead of
// folding it into the returned command string: sshd hands the command text to the
// remote shell as its argv, which any local account can read off that process in
// `ps` for as long as it runs. The caller must pipe the returned reader into the
// session as real stdin (see run); the script reads it once with `read -r PW` and
// keeps it only in a shell variable, which does not appear in argv.
func probeCommand(user, sudoPW, probePath, probeDigest, bundlePath, bundleDigest string, emitSnapshot bool) (cmd string, stdin io.Reader) {
	args := ""
	if emitSnapshot {
		args = " --emit-snapshot"
	}
	direct := probePath + " --rules " + bundlePath + args
	if user == "root" {
		return "sh -c " + shellArg(lockedProbeScript("/run/bladedr-probe", direct)), nil
	}
	direct = "sh -c " + shellArg(lockedProbeScript(probeCacheDir+"/scan-lock", direct))
	priv := shellArg(privilegedProbeScript(probePath, probeDigest, bundlePath, bundleDigest, args))
	if sudoPW == "" {
		return "if sudo -n -l sh >/dev/null 2>&1; then sudo -n sh -c " + priv + "; else " + direct + "; fi", nil
	}
	script := `read -r PW
feed() { printf '%s\n' "$PW"; }
if feed | sudo -S -p '' -l sh >/dev/null 2>&1; then feed | sudo -S -p '' sh -c ` + priv + `; else ` + direct + `; fi`
	return "sh -c " + shellArg(script), strings.NewReader(sudoPW + "\n")
}

// verifyDigestScript guards a step that is about to read or run bytes staged in a
// directory the scan account (not root) controls: it refuses to continue unless
// fileExpr's sha256 matches digestExpr, both already shell-quoted (a variable
// reference like `"$B/sensor"` or a shellArg-escaped literal). sensorDeployScript
// runs this immediately before copying the sensor binary into a root-owned path
// and before extracting the policy bundle — the same upload-then-sudo-run gap
// privilegedProbeScript closes for the probe path, where the digest is likewise
// server-computed and checked just before the privileged step that trusts it.
func verifyDigestScript(fileExpr, digestExpr, what string) string {
	return `[ "$(sha256sum ` + fileExpr + ` | cut -d' ' -f1)" = ` + digestExpr + ` ] || { echo "` + what + ` changed after upload; refusing to use it" >&2; exit 1; }`
}

// privilegedProbeScript runs as root. The cache directory belongs to the scan account,
// so executing the probe from it would let anyone holding that account — but not its
// sudo password — swap the binary between the digest check and the run, and be handed
// root by the next scan. Both files are copied into a root-owned directory and checked
// against the digests the server computed before anything executes; a mismatch fails
// the scan rather than falling back, because it means something rewrote the probe.
func privilegedProbeScript(probePath, probeDigest, bundlePath, bundleDigest, args string) string {
	return lockedProbeScript("/run/bladedr-probe", `d=$(mktemp -d) || exit 1
trap 'rm -rf "$d"' EXIT
cp `+probePath+` "$d/probe" && cp `+bundlePath+` "$d/rules.json" || exit 1
[ "$(sha256sum "$d/probe" "$d/rules.json" | cut -d' ' -f1 | tr '\n' ' ')" = "`+probeDigest+` `+bundleDigest+` " ] || { echo "probe or rule bundle changed after upload; refusing to run it as root" >&2; exit 1; }
"$d/probe" --rules "$d/rules.json"`+args)
}

// The remote lock survives a control-plane sleep or lease reclaim. Acquire it
// before starting the probe so a waiting attempt cannot appear in /proc as a
// second collector. Never unlink the lock file: waiters must share its inode.
//
// Polled with `flock -n`, not `flock -w`: busybox's flock (Alpine and other
// minimal images) implements -s/-x/-u/-n but not -w, so a target running it
// instead of util-linux would fail every scan with "unrecognized option" before
// the probe ever ran. -n (fail immediately) is the one wait-related flag both
// implementations agree on, so a 30s wait is built from 300 of those at 100ms.
func lockedProbeScript(dir, command string) string {
	return cacheDirScript(dir) + `
umask 077
[ ! -L "$d/scan.lock" ] && { [ ! -e "$d/scan.lock" ] || [ -f "$d/scan.lock" ]; } || { echo "unsafe scan lock" >&2; exit 1; }
exec 9>>"$d/scan.lock"
i=0
while ! flock -n 9; do
  i=$((i + 1))
  [ "$i" -ge 300 ] && { echo "probe lock unavailable" >&2; exit 75; }
  sleep 0.1
done
` + command
}

// maxRemoteOutputBytes bounds how much of a single remote command's stdout or
// stderr run() keeps in memory. A scan target is not fully trusted (it may be
// compromised, or just a probe gone wrong), and the control plane runs commands
// against many of them, often concurrently; without a cap, one host returning an
// unbounded stream — accidentally or as a deliberate denial-of-service attempt —
// would grow server memory without limit. A legitimate snapshot's JSON is low
// single-digit MiB today, so 64 MiB leaves ample headroom while still being far
// short of "unbounded."
const maxRemoteOutputBytes = 64 << 20

// capturedOutput keeps up to limit bytes written to it and discards the rest,
// recording that truncation happened instead of silently handing the caller a
// partial result it could misinterpret as complete.
type capturedOutput struct {
	buf       bytes.Buffer
	limit     int
	written   int
	truncated bool
}

func (c *capturedOutput) Write(p []byte) (int, error) {
	c.written += len(p)
	if c.written > c.limit {
		c.truncated = true
	}
	if room := c.limit - c.buf.Len(); room > 0 {
		keep := p
		if len(keep) > room {
			keep = keep[:room]
		}
		c.buf.Write(keep)
	}
	return len(p), nil
}

// run executes a single command in its own session, optionally piping stdin, and
// returns stdout. When stdin is provided it is copied through an explicit
// StdinPipe that is closed afterward, so the remote command sees EOF (important
// for streaming a multi-MB probe binary through `cat`). Stderr is folded into
// the returned error. Output beyond maxRemoteOutputBytes on either stream fails
// the command rather than returning a silently truncated result.
func run(client *ssh.Client, cmd string, stdin io.Reader) ([]byte, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	out := &capturedOutput{limit: maxRemoteOutputBytes}
	errb := &capturedOutput{limit: maxRemoteOutputBytes}
	sess.Stdout = out
	sess.Stderr = errb

	finish := func(runErr error) ([]byte, error) {
		if out.truncated || errb.truncated {
			return nil, fmt.Errorf("remote command output exceeded %d bytes; refusing a truncated result", maxRemoteOutputBytes)
		}
		if runErr != nil {
			return out.buf.Bytes(), fmt.Errorf("%w: %s", runErr, strings.TrimSpace(errb.buf.String()))
		}
		return out.buf.Bytes(), nil
	}

	if stdin == nil {
		return finish(sess.Run(cmd))
	}

	wc, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := sess.Start(cmd); err != nil {
		return nil, err
	}
	if _, err := io.Copy(wc, stdin); err != nil {
		wc.Close()
		return nil, err
	}
	wc.Close()
	return finish(sess.Wait())
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// dial opens an SSH client to the host, closing it when ctx is cancelled so a hung
// host can't block past the deadline.
func (t *SSHTransport) dial(ctx context.Context) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{User: t.User, Auth: t.Auth, HostKeyCallback: t.hostKeyCallback, Timeout: t.Timeout}
	d := net.Dialer{Timeout: t.Timeout}
	conn, err := d.DialContext(ctx, "tcp", t.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", t.Addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, t.Addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("ssh handshake: %w", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	go func() { <-ctx.Done(); client.Close() }()
	return client, nil
}

// DeploySensor installs and starts the eBPF sensor on the host: it uploads the
// sensor binary + the policy bundle (gzip tar) + a deploy script, then runs the
// script as root (Tetragon + the sensor need root). sudoPW (the host's password,
// when password-auth) lets a non-root SSH user escalate via `sudo -S`; for a root
// or NOPASSWD user pass "". The privileged script runs under one sudo so its
// docker/tetragon/sensor steps don't each re-prompt.
//
// The sensor binary and policy bundle are uploaded to the same scan-account-owned
// staging directory the probe path uses, then referenced by a later, separate
// root-run script — the same upload-then-sudo-run shape privilegedProbeScript
// exists to protect: a window during which anyone holding the scan account, but
// not its sudo password, could swap the staged file and have the next root step
// run or load their substitute instead. So deploy.sh gets the same server-computed
// digests probeCommand already passes for the probe path, and checks them itself,
// as root, right before each file is used.
func (t *SSHTransport) DeploySensor(ctx context.Context, sensorBin, policyTar []byte, serverURL, hostID, ingestToken, sudoPW string) error {
	client, err := t.dial(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	// Same ownership guarantee as the scan path: the staging directory holds the
	// sensor binary and the ingest credential before the privileged script consumes
	// them, so it must not be writable by another local account.
	if out, err := run(client, cacheDirScript(probeCacheDir), nil); err != nil {
		return fmt.Errorf("prepare staging dir: %w (%s)", err, bytes.TrimSpace(out))
	}
	if _, err := run(client, "cat > /tmp/.bladedr/sensor && chmod +x /tmp/.bladedr/sensor", bytes.NewReader(sensorBin)); err != nil {
		return fmt.Errorf("upload sensor: %w", err)
	}
	if _, err := run(client, "cat > /tmp/.bladedr/policies.tgz", bytes.NewReader(policyTar)); err != nil {
		return fmt.Errorf("upload policies: %w", err)
	}
	// Upload the credential over SSH stdin into a mode-0600 file. It must not be an
	// argument of the remote shell, where it would be observable through process
	// listings while deployment is in progress.
	if _, err := run(client, "umask 077; cat > /tmp/.bladedr/sensor-token", strings.NewReader(ingestToken)); err != nil {
		return fmt.Errorf("upload sensor credential: %w", err)
	}
	if _, err := run(client, "cat > /tmp/.bladedr/deploy.sh", strings.NewReader(sensorDeployScript)); err != nil {
		return fmt.Errorf("upload script: %w", err)
	}
	sensorSum := sha256.Sum256(sensorBin)
	policySum := sha256.Sum256(policyTar)
	cmd, cmdStdin := t.asRoot(sudoPW, "sh /tmp/.bladedr/deploy.sh "+shellArg(serverURL)+" "+shellArg(hostID)+
		" "+shellArg(hex.EncodeToString(sensorSum[:]))+" "+shellArg(hex.EncodeToString(policySum[:])))
	if out, err := run(client, cmd, cmdStdin); err != nil {
		return fmt.Errorf("deploy: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// StopSensor tears down the sensor + Tetragon on the host (systemd unit if present,
// else the nohup fallback).
func (t *SSHTransport) StopSensor(ctx context.Context, sudoPW string) error {
	client, err := t.dial(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	// Tear down the container first and unconditionally, so its removal never depends
	// on an earlier step (systemctl/pkill) succeeding; each step is isolated with
	// `|| true` because the host may hold a partial install. `docker stop` before
	// `rm -f` handles the `--restart` policy cleanly.
	stop := `docker stop bladedr-tetragon >/dev/null 2>&1 || true
docker rm -f bladedr-tetragon >/dev/null 2>&1 || true
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now bladedr-sensor >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/bladedr-sensor.service
  systemctl daemon-reload >/dev/null 2>&1 || true
fi
pkill -f '[/]opt/bladedr/sensor' 2>/dev/null || true
pkill -f '[/]tmp/.bladedr/sensor' 2>/dev/null || true
# A docker that cannot be asked is not an empty one: without this an account lacking
# the rights reported a clean teardown while Tetragon kept running.
running=
if command -v docker >/dev/null 2>&1; then
  running=$(docker ps -q -f name=bladedr-tetragon) || { echo "cannot query docker" >&2; exit 1; }
fi
if [ -z "$running" ]; then echo "left=0"; else echo "left=1"; fi`
	cmd, cmdStdin := t.asRoot(sudoPW, stop)
	out, err := run(client, cmd, cmdStdin)
	if err != nil {
		return fmt.Errorf("stop sensor: %w (%s)", err, bytes.TrimSpace(out))
	}
	if !bytes.Contains(out, []byte("left=0")) {
		return fmt.Errorf("sensor teardown incomplete: %s", bytes.TrimSpace(out))
	}
	return nil
}

// wrapSudo runs cmd under sudo with a password: when one is given, it is read once from real
// SSH stdin into a shell variable and piped to `sudo -S` from there, never folded
// into the returned command text — the same reasoning as probeCommand's doc
// comment: sshd hands that text to the remote shell as its argv, which any local
// account can read off that process in `ps` for as long as it runs. Without a password
// cmd is returned unchanged; callers go through asRoot, which decides how to escalate.
func wrapSudo(pw, cmd string) (string, io.Reader) {
	if pw == "" {
		return cmd, nil
	}
	// sh -c, and cmd as a single quoted argument. Without it the remote shell splits a
	// compound command on the first ";" and hands sudo only the fragment before it: the
	// rest then runs unprivileged, and any variable the first fragment set is gone. That
	// is not a theoretical parse — kill_process built "pid=1234; if [ ... ]" and sudo
	// took "pid=1234" as an environment assignment, so the guard compared an empty pid
	// and refused every kill on a password-sudo host.
	script := `read -r PW
printf '%s\n' "$PW" | sudo -S -p '' sh -c ` + shellArg(cmd)
	return "sh -c " + shellArg(script), strings.NewReader(pw + "\n")
}

// asRoot runs cmd as root when the account can get there, the same way probeCommand
// does for scans: root already, the stored sudo password, or passwordless sudo. An
// account with none of these runs cmd as itself and gets the command's own refusal.
func (t *SSHTransport) asRoot(sudoPW, cmd string) (string, io.Reader) {
	if t.User == "root" {
		return cmd, nil
	}
	if sudoPW != "" {
		return wrapSudo(sudoPW, cmd)
	}
	quoted := shellArg(cmd)
	return "if sudo -n -l sh >/dev/null 2>&1; then sudo -n sh -c " + quoted + "; else sh -c " + quoted + "; fi", nil
}

// shellArg single-quotes a string for safe use in a remote shell command.
func shellArg(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// sensorDeployScript runs on the host as root. Args: $1=control-plane URL, $2=host id.
// It installs the sensor + curated policy bundle into a persistent dir (/opt/bladedr,
// so it survives reboot), launches Tetragon as a restart-always container, and runs
// the sensor as a systemd unit (Restart=always, After=docker) — falling back to nohup
// where systemd is absent.
//
// The token is not an argument: it arrives over SSH stdin in a mode-0600 file, which
// the script reads and immediately unlinks, then writes into a mode-0600
// EnvironmentFile. Passing it in argv would expose it in `ps` on the target for the
// length of the deployment, and the unit file itself is world-readable.
var sensorDeployScript = `#!/bin/sh
set -u
SERVER="${1:?server url}"; HOSTID="${2:?host id}"; SENSOR_DIGEST="${3:?sensor digest}"; POLICY_DIGEST="${4:?policy digest}"
SRC=/tmp/.bladedr; B=/opt/bladedr
TOKEN=$(cat "$SRC/sensor-token") || { echo "sensor credential missing"; exit 1; }
rm -f "$SRC/sensor-token"
` + verifyDigestScript(`"$SRC/policies.tgz"`, `"$POLICY_DIGEST"`, "policy bundle") + `
mkdir -p "$B/policies" "$B/off" "$B/export"
cp "$SRC/sensor" "$B/sensor"
` + verifyDigestScript(`"$B/sensor"`, `"$SENSOR_DIGEST"`, "sensor binary") + `
chmod 0755 "$B/sensor"
rm -rf "$B/policies"/* "$B/off"/*
tar xzf "$SRC/policies.tgz" -C "$B/policies" 2>/dev/null || { echo "untar failed"; exit 1; }
cd "$B/policies" || exit 1
rm -f *.backup
for f in *.yml *.yaml; do
  [ -f "$f" ] || continue
  case "$f" in *cve-*|*dirtyfrag*|*iouring*|*userfaultfd*) mv "$f" "$B/off/"; continue;; esac
  for s in $(grep -E "^[[:space:]]*-?[[:space:]]*call:" "$f" | sed -E 's/.*call:[[:space:]]*"?([^"]+)"?.*/\1/'); do
    case "$s" in sys_*|__*) continue;; esac
    grep -qw "$s" /proc/kallsyms || { mv "$f" "$B/off/"; break; }
  done
done
docker rm -f bladedr-tetragon >/dev/null 2>&1
docker run -d --name bladedr-tetragon --restart unless-stopped --privileged --pid=host --cgroupns=host \
  -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf:ro -v /sys/fs/bpf:/sys/fs/bpf:rw \
  -v "$B/policies":/etc/tetragon/tetragon.tp.d:ro -v "$B/export":/var/log/tetragon:rw \
  quay.io/cilium/tetragon:v1.7.0 --export-filename /var/log/tetragon/tetragon.log \
  --tracing-policy-dir /etc/tetragon/tetragon.tp.d >/dev/null || { echo "tetragon start failed"; exit 1; }
printf 'BLADEDR_INGEST_TOKEN=%s\n' "$TOKEN" > "$B/sensor.env"; chmod 0600 "$B/sensor.env"
ARGS="--export-file $B/export/tetragon.log --policy-dir $B/policies --server $SERVER --host-id $HOSTID"
if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/bladedr-sensor.service <<UNIT
[Unit]
Description=bladedr eBPF sensor (Tetragon -> control plane)
After=docker.service network-online.target
Wants=network-online.target
[Service]
EnvironmentFile=$B/sensor.env
ExecStart=$B/sensor $ARGS
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable bladedr-sensor >/dev/null 2>&1
  # restart (not enable --now, a no-op when already active) so a re-deploy picks up
  # the new binary/policies/unit even if the sensor is already running.
  systemctl restart bladedr-sensor >/dev/null 2>&1
  echo "sensor deployed (systemd): policies=$(ls "$B/policies"/*.y*ml 2>/dev/null | wc -l) skipped=$(ls "$B/off" 2>/dev/null | wc -l)"
else
  pkill -f '[/]opt/bladedr/sensor' 2>/dev/null; sleep 3
  BLADEDR_INGEST_TOKEN="$TOKEN" setsid nohup "$B/sensor" $ARGS >"$B/sensor.log" 2>&1 &
  echo "sensor deployed (nohup; no systemd): policies=$(ls "$B/policies"/*.y*ml 2>/dev/null | wc -l)"
fi
`
