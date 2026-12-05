# Changelog

Notable changes. Format loosely follows [Keep a Changelog](https://keepachangelog.com);
versions follow [SemVer](https://semver.org).

## [Unreleased]

### Added

- `scripts/live-host.sh` and the `live-host` workflow run the product end to end on
  fresh amd64 and arm64 runners: a root scan, sensor deploy with real Tetragon to a
  host recorded with the wrong architecture, approved response actions, sensor removal,
  and a scheduled scan of a 20-container fleet under full CPU load.
- Tests that run the SSH transport's remote scripts in a real shell over a real SSH
  session (probe upload and cache, host-key pinning, sensor deploy and teardown, an
  approved `kill_process`, a concurrent fleet scan), and store contract cases for
  export deliveries, users, sessions, sensor tokens, audit paging, schedules,
  collections, scans and leases on both backends.

### Fixed

- The in-memory store could skip an audit event when paging through events that share
  a timestamp. Postgres was not affected.

## [0.9.10] - 2026-12-05

Fixes response actions and the sensor on accounts that reach root through passwordless
sudo, finds each host's architecture by itself, makes sensor findings name what was
touched, and refuses cross-origin browser requests. No migration. Replace the image, or
the server and both probes.

**Check after upgrading:** redeploy the sensor (disable and enable it) to get the new
findings; behind a reverse proxy that rewrites the `Host` header, set
`BLADEDR_TRUSTED_ORIGINS` or the console's sign-in and changes are refused with 403.

### Security

- State-changing requests that a browser sends from another origin are refused. If a
  reverse proxy rewrites the `Host` header, keep the original or set the new
  `BLADEDR_TRUSTED_ORIGINS`.
- The server image upgrades its Alpine packages at build time.

### Changed

- Sensor findings record the policy's captured arguments and a `target`, and are
  deduplicated by policy, binary and target. Redeploy the sensor to get this; findings
  already recorded under the old key stay as they are and stop receiving hits. One
  program opens at most 100 such findings per policy, and the sensor tracks at most
  1000 programs, so a loop over random names cannot fill the findings table.
- A host's architecture no longer needs to be given. The scanner and the sensor deploy
  ask the host (`uname -m`) and use the matching binary; the console, `bladectl` and
  `scripts/add-host.sh` stop defaulting to amd64.
- CI runs `golangci-lint`.

### Fixed

- Response actions and sensor enable/disable now use passwordless sudo, as scans
  already did. With a key credential for a non-root account they ran unprivileged and
  failed, and disabling the sensor could report success while Tetragon kept running.
- An arm64 host added without an architecture was recorded as amd64 and every scan
  failed until someone corrected it.
- The systemd configuration in the deployment guide set `BLADEDR_DATABASE_URL` with a
  trailing comment, which systemd keeps as part of the value. `-keygen` now prints its
  comments on their own lines, and the server ignores anything after the node key.
- `yama-ptrace-scope-disabled` no longer fires on an untouched Debian host.
- The attack lab reports a technique it could not clean up, and a dataset write that
  failed on close.

## [0.9.9] - 2026-12-05

Security advisory for the credential issue fixed here:
[GHSA-6799-3c9c-9343](https://github.com/mar0ls/bladedr/security/advisories/GHSA-6799-3c9c-9343).

Closes a path from the operator role to stored SSH secrets, makes `isolate_host`
contain containers, updates dependencies with published advisories and fixes problems
found by installing and running every tier on real Linux machines. No migration.
Replace the image, or the server and both probes.

**Check after upgrading:** automation that attaches credentials with an operator account
now gets 403, and hosts with containers that are isolated need `restore_network` and
`isolate_host` again.

### Security

- Updated `golang.org/x/crypto` and `golang.org/x/text` past four advisories reachable
  from the server (denial of service through SSH peers and string preparation), and
  `cel-go` past one that is not reached. Base images are refreshed and CI now runs
  `govulncheck`.
- An operator could add a host at any address with a stored credential's id, and the
  next scan sent that secret there. Attaching a stored credential through the API now
  requires an administrator, and an operator can no longer move the port of a host
  that has a stored credential, or replace its login while keeping the stored sudo
  password.
- `isolate_host` filtered only input and output, so containers on an isolated host
  kept their network, including connections already open. Forwarded traffic is now
  dropped. Check hosts isolated by an earlier version that run containers.
- Responses carry `X-Content-Type-Options`, `X-Frame-Options`,
  `Content-Security-Policy: frame-ancestors 'none'` and `Referrer-Policy`.

### Changed

- `DESIGN.md` describes what is built; the deployment guide and manual gained restore,
  host-key, sizing and sensor notes.
- The ECS export is streamed in pages and the Hosts page counts findings in the
  database. With 500,000 findings both loaded them all into memory.

### Removed

- Functions only tests used: `risk.LoadReviewedDataset`, `risk.TrainLogistic`,
  `rules.NewEngine` and `secrets.FromPublicKey`.

### Fixed

- The documented database step of the systemd installation could not work.
- `scripts/demo.sh` waited on a missing route and did not wait for its scan.
- `isolate_host` blocked DHCP renewal, so a leased host would eventually lose its
  address. DHCP and IPv6 neighbour discovery are now allowed.
- Disabling the eBPF sensor reported success when the host could not be reached,
  leaving Tetragon running. It still revokes the credential, and now returns the error.
- A host with a credential but no address was scanned with the local probe; the scan
  now fails with that reason.
- `bladedr-lab --out` and `--scenes-out` mangled absolute paths.
- Response action errors no longer include the `sudo` password prompt.
- `PATCH /api/v1/hosts/{id}` answered 200 and changed nothing for `credential_id`
  and `ssh_port`. Both are now applied, and unknown fields are rejected with 400.

## [0.9.8] - 2026-12-04

Fixes the risk queue and the redacted export from 0.9.7, adds an export of the
fitted model and ships a user manual. No migration. Replace the image.

**If you used 0.9.7:** files made with `--redact` can be reversed for rule and lab
technique ids, so export them again. If analysts used both the Findings page and
the risk queue, empty the blind sample; see
[docs/deployment.md](docs/deployment.md#blind-flag-and-redacted-exports-098).

### Added

- User manual in LaTeX and PDF: [docs/user-manual.pdf](docs/user-manual.pdf),
  rebuilt with `make manual`.
- Admin-only `GET /api/v1/risk/model` and `bladectl risk model export` serialise
  the fitted Naive Bayes counts with the feature schema and training-set
  provenance. The artifact is per-deployment and documented in
  [docs/risk-model.md](docs/risk-model.md); it is not loaded back automatically.
  The `augmented` field says whether the counts include synthetic rows.

### Security

- `redact=true` on the risk export used unkeyed hashes of values from small public
  sets. It now uses HMAC-SHA-256 under a random per-export key and also drops
  `category` and `mitre`. Redacted files from different exports can no longer be
  joined on ids.
- `bladectl ... --out` left the mode of an existing file unchanged; regular files
  are now set to 0600.

### Changed

- Only verdicts on the risk queue's blind sample are recorded as blind. The
  Findings page used to send `blind: true` for every finding, including those
  whose priority the queue displays.

### Fixed

- The risk queue printed the 0–1 probability as a percentage under the priority
  (a priority of 67 over "1%"). The duplicate figure is gone.
- The risk queue ranked only the 200 most recently seen open findings. It now
  ranks all of them and says when the list shown is truncated.
- A verdict written while the risk model or report was being computed could leave
  the stale result cached for up to 30 seconds.
- Process evidence could be reported as stable when a process exited, or
  re-executed a replacement at the same path, during collection. 0.9.7 had
  loosened this check to get past a CI failure whose real cause was the test's
  `sleep` (uutils) exiting once its file was deleted.
- `risk_benchmark.py` rejects an unknown `--models` name instead of failing with a
  traceback.
- Release notes named a `v`-prefixed image tag that does not exist.
- Released binaries other than the first were stamped `vcs.modified=true`.
- Three staging-directory tests failed on macOS.

## [0.9.7] - 2026-12-03

Risk triage now records whether an analyst saw the model's ranking when making a
verdict, reports agreement on the blind subset separately, and adds a ranked queue
plus an offline benchmark for comparing scorers. Migration **0013** adds
`observations.verdict_blind`; it is automatic and defaults existing rows to false,
so the agreement sample starts empty until new labels arrive. Replace the image.

### Added

- Risk queue (`/ui/risk`): open findings ordered by model priority. A stable
  1-in-5 blind sample sits in a separate table with the priority hidden; verdicts
  there are recorded blind, the rest are recorded ranked.
- `blind` on `PATCH /api/v1/observations/{id}` and on bulk triage. `/risk/stats`
  reports `blind_labeled`, `blind_positives`, `blind_negatives` and out-of-fold
  `blind_cv_*` agreement, with a reason when the sample is too small or one-sided.
- `/api/v1/risk/export` (admin-only JSONL) and `bladectl risk export [--redact]`.
  Redaction hashes ids, rule ids and groups consistently while keeping the feature
  vector and grouping usable by the offline benchmark.
- `scripts/risk_benchmark.py`: grouped-fold comparison of the production Naive
  Bayes, a class-weighted logistic regression, the rule-prior and static baselines,
  plus optional scikit-learn forest and TabPFN models. `--ablate-prefix rule:` and
  `--leave-one-rule-out` expose when a perfect score is only a rule lookup.
- A class-weighted logistic-regression challenger evaluated under the same folds as
  Naive Bayes; `/risk/stats` returns its figures as `logistic`.
- Per-rule labelled counts, positive share, static score and fleet-only figures in
  `/risk/stats` (`rules`).
- Cached risk labels, model and evaluation. Verdict, disposition, host-deletion and
  API-triggered retention writes invalidate them; the 30-second TTL covers another server
  instance sharing the database.

### Changed

- Findings-page verdicts are recorded blind: that page has never shown the model's
  priority. API clients that display the ranking must leave `blind` false.
- `docs/deployment.md`, `docs/ml-validation.md` and the README describe the new
  labels, export and benchmark workflow.

### Fixed

- Postgres reopen detection compared a scan's started-at (application clock) with
  an observation's last-seen (database clock). A one-second tolerance stops a skewed
  clock from reopening a finding that never disappeared.
- The Docker build context now ignores macOS `._*` sidecars and the local
  `.bladedr.env`, so a resource-fork copy of a SQL file cannot be embedded as a
  bogus migration.

## [0.9.6] - 2026-11-01

Found while putting 0.9.5 behind a reverse proxy: the console had no tab icon and
the bare address answered with an error. Also a new base image (the old one is past
end of life) and deployment documentation brought up to date, with a second compose
example that serves HTTPS itself. No database migrations; replace the image.

### Fixed

- `GET /` answered `401` from the API's auth layer, so typing or bookmarking just
  the host (`https://bladedr.local`) showed an error instead of the login page. It
  now redirects to the console, which sends a signed-out visitor to `/ui/login`.
- The console named no tab icon and served no `/favicon.ico`, so every bladedr tab
  was blank. It now serves one (the shield from the logo, 64x64) at `/ui/favicon.png`
  and `/favicon.ico`, reachable without a session because the browser asks for it on
  the login page.
- The runtime image was built on Alpine 3.20, which reached end of life in April
  2026 and no longer receives security fixes. It is now Alpine 3.24, and the Go build
  image digest is refreshed. Both stay pinned by digest.
- The server logged `no shield-*.yml policies found` when the policy directory was
  empty. Any `*.yml` or `*.yaml` is loaded; the message now says so.
- Removed `make migrate`. It applied only migration 0001 and bypassed
  `schema_migrations`; the server migrates on startup.

### Added

- `docs/compose.tls.example.yml`: control plane, ParadeDB and a one-shot service that
  generates a self-signed certificate on first start, so the console is HTTPS
  without a reverse proxy. The host port is `BLADEDR_PORT` (default 8389). The
  certificate generator makes the key readable by the server's uid 10001; without
  that the server exits with `permission denied` on Linux. Clients that verify the
  server certificate, such as `bladectl` and the eBPF sensor, need that certificate
  trusted.
- `docs/.env.example`, a template for both compose files. Required values are empty,
  so compose refuses to start rather than run on a placeholder password.
- `docs/dockerhub.md`, the Docker Hub page, kept with the repository.

### Changed

- `docs/deployment.md` is now an install guide: requirements for the control plane
  and the monitored hosts, Docker Compose and binaries-plus-systemd walkthroughs,
  first steps, TLS, backup and upgrades. The systemd example now sets
  `BLADEDR_PROBE_LINUX_*`, without which SSH scans fail with `no probe binary
  configured`. The section on scan locking, previously marked unreleased, is filed
  under the 0.9.4 upgrade notes.
- `docs/compose.example.yml` pins the current release and takes
  `BLADEDR_SERVER_URL` and an optional `BLADEDR_ADMIN_PASSWORD`.
  `docker-compose.yml` now says plainly that it is a development database.
- README: documents the `flock` requirement on scanned hosts (in effect since 0.9.4)
  and links the install guide.

## [0.9.5] - 2026-10-24

Four findings from continued review after 0.9.4: a password-only MFA bypass
(`setupMFA` could silently disable or take over an account's second factor), a
response action that couldn't kill the exact kind of process it exists to kill,
a false positive from containerd's own image-unpacking, and a new detection rule
for web-shell/command-injection pivots.

### Fixed

- `setupMFA` only ever checked the password, even when the account already had
  MFA enabled, and would silently generate and store a replacement secret with
  `MFAEnabled` reset to `false` before any new code was confirmed. Anyone who
  obtained just the password — the one credential MFA exists to contain the
  blast radius of — could use it to disable MFA immediately or take over the
  account under a secret of their own choosing. `disableMFA` has always
  required the password *and* a current MFA code; `setupMFA` now holds the
  same bar once MFA is enabled. A first-time setup still needs only the
  password.
- `kill_process`'s PID-reuse guard read `/proc/$pid/exe` via `readlink -f` and
  compared it to `expected_exe`, but `readlink -f` appends `" (deleted)"` once
  the backing file is gone — exactly the `deleted-running-binary` case, one of
  this EDR's own detections and a prime candidate for this playbook.
  `expected_exe`, naturally copied from that finding's evidence (stored
  without the suffix), never matched, so the guard refused to kill exactly
  the process an analyst would most want to. The live reading is now
  normalized the same way before comparing.
- `suid-in-writable-path` flagged standard shadow-utils/util-linux SUID
  binaries (`su`, `passwd`, `mount`, ...) momentarily visible under a
  containerd layer-extraction scratch directory while an image was being
  unpacked — not an attacker-planted binary. The collector now skips anything
  under a `containerd-mount<random>` directory.

### Added

- New rule `shell-child-of-web-server` (execution, T1059.004): a shell process
  whose direct OS parent is a web server binary — the shape of a web shell or
  command-injection pivot. Fills in what had been the thinnest-covered
  detection tactic (execution had one rule before this). Left medium, not
  critical, since `php-fpm`'s own `shell_exec()`/`system()` produces the
  identical shape for a legitimate app shelling out to a CLI tool — the
  ambiguity is left for the risk model to learn from. `poligon` gets a
  matching technique and the helper gains `--spawn-shell` to give it a real
  child process with the right PPID.

## [0.9.4] - 2026-10-21

A STRIDE-style review of the sensor/SSH/audit paths, five findings fixed with
tests: a leaked sensor token could poison the ML risk model, run an unverified
binary as root, or read a sudo password off a local process listing; a
compromised scan target could exhaust server memory; an audit outage could go
unnoticed. Also fixes a real `UpdateHost` race found investigating a host stuck
reporting `pending`, and adds `docs/threat-model/` — the system's trust
boundaries as runnable pytm code.

### Added

- `docs/threat-model/`: the system's trust boundaries as runnable pytm code
  (`model.py`), companion to `SECURITY.md`'s prose version. Generates a data-flow
  diagram, a sequence diagram and a JSON/Markdown summary; each dataflow's `note`
  cites the Go source and test behind its current control flags, including the five
  fixes below.

### Fixed

- Agentless launches take a host-side `flock` before starting a probe, preventing
  overlapping privileged collectors after queue lease reclaim. Waiters remain
  shells, not extra probe processes. Remote hosts now require `flock`.
- Queue workers revalidate job ownership after the remote command returns. Results
  from cancelled or superseded attempts are discarded without creating findings
  or marking the host unreachable.
- `POST /hosts/{id}/events` decoded a sensor batch straight into `store.Observation`,
  so a leaked per-host sensor token could set its own `verdict` (poisoning the ML
  risk model and the fleet trust gate), `id` (colliding with an unrelated
  observation) or `status` (self-resolving its own finding). The handler now decodes
  into an allowlisted type carrying only detection metadata; `HostID`, `Source`,
  `Status` and `Verdict` stay server-assigned.
- `DeploySensor` uploaded the sensor binary and policy bundle to the scan account's
  cache directory, then ran them as root over a separate `sudo` step with no
  integrity check — the same upload-then-sudo-run window the probe path's digest
  check exists to close, just left open here. `deploy.sh` now takes server-computed
  sha256 digests and refuses to proceed if either file changed after upload.
- The non-root probe path, and separately `wrapSudo` (shared by `DeploySensor`,
  `StopSensor` and the response-action runner), fed the account's sudo password to
  `sudo -S` embedded in the command text sshd hands the remote shell as its argv,
  readable by any local account via `ps` for as long as that process ran. Both now
  travel only as real SSH stdin, read once into a shell variable.
- `POST /hosts/{id}/events`'s `Severity`/`Score` were allowlisted but unvalidated:
  the legitimate sensor only ever sends one of five known severity labels and the
  matching 0-100 score it derives from that label, so a leaked token sending an
  arbitrary severity string or out-of-range score would skew that host's triage
  display and, while the risk model is untrained, its score-derived fallback
  probability directly. Both are now validated against the same bounds.
- `run()` captured a scan target's stdout/stderr into unbounded buffers, so a
  compromised or merely misbehaving host could grow control-plane memory without
  limit. Output is now capped at 64 MiB per stream; exceeding it fails the command
  instead of returning a partial result.
- Audit log writes that failed (disk full, DB unreachable) were silently discarded,
  leaving no trace that anything had gone unrecorded. Failures are now logged and
  counted in a new `bladedr_audit_append_failures_total` metric; the triggering
  action still completes.
- `UpdateHost` overwrites every column, so a scan's own outcome and the SSH dial's
  TOFU host-key pinning — both background writes racing on the same host row —
  could silently revert each other, observed in practice as a host stuck reporting
  `pending` after a scan that had actually just succeeded. Both now go through
  narrow, single-column setters (`SetHostOnline`, `SetHostUnreachable`,
  `SetHostSSHHostKey`) instead.

### Added

- Temporary-path and deleted-file process findings include bounded executable
  hashes, process start ticks, parent/session details, cgroup and executable/ancestor
  ownership and modes.
  Missing or changing evidence is explicit. No probe-name allowlist or automatic
  FP classification was added.

## [0.9.3] - 2026-10-11

A status-code fix found the same day it shipped: enabling the eBPF sensor on a server
with no policy bundle answered 502, read as the host being unreachable, and cost a host
record. Also: unit coverage for `internal/probe`'s detection-logic parsers and
`internal/export`'s syslog delivery, previously exercised only by a full lab run or not
at all.

### Fixed

- `POST /hosts/{id}/sensor` answered 502 (Bad Gateway) when the server itself had no
  sensor binary, no policy bundle, or no SSH wiring configured — discovered 2026-10-11
  clicking "Enable" in the console: 502, read as the host being unreachable, host deleted.
  None of those are a failed attempt to reach the host; they're the server not being set
  up for the eBPF tier. They now answer 503 (Service Unavailable), matching every other
  "this install isn't configured for that" error in the API. A real SSH/deploy failure
  still answers 502.

### Known limitations

- Process-level rules that dedup on `item.exe` (`exec-from-world-writable`,
  `process-ld-preload-env`, and siblings) can merge two distinct processes that happen to
  share an executable path into one observation, keeping only the last-evaluated instance's
  evidence. Detection still fires; only the evidence of one contributing process survives.
  See [COVERAGE.md](COVERAGE.md#known-limitations). Not fixed here — it touches every rule
  using that dedup pattern, wider than a patch.

## [0.9.2] - 2026-10-10

Adds detection of credential paths between hosts and of libraries loaded into running
processes, tracks analyst verdicts separately from workflow status, and makes scans through
sudo complete instead of partial. Back up the database before upgrading: this release adds
migrations 0010–0012, which are forward-only, so a downgrade needs the backup. After
upgrading, enter a sudo password on hosts whose account needs one (Hosts → edit); every host
needs one scan before cross-host findings appear. Earlier status-based triage no longer
counts as training data — assess findings with Confirm finding / Close as FP.

### Added
- Credential tracking across the fleet, for the paths an intruder uses to move between
  machines. The probe now reads password-hash schemes from `/etc/shadow` and finds SSH
  private keys under home directories; the server keeps a current per-host inventory and
  reports a key authorized on several hosts (`fleet-shared-ssh-key`), a private key stored
  on one host that opens others (`ssh-private-key-grants-access`), a private key copied
  between hosts, and a password hash shared across hosts or accounts. Two host-level rules
  join them: `weak-password-hash-scheme` and `unprotected-ssh-private-key`. Only
  fingerprints leave a host — a SHA-256 of each key, a truncated SHA-256 of each hash —
  never a key or a hash. Needs root for `/etc/shadow` and other users' homes; an
  unprivileged scan reports that it could not read them. Password-hash and private-key
  identifiers are kept out of the baseline, so a changed password is not drift. The probe
  binary grows by about 2 MB (the SSH library used to read key files).
- Three rules for libraries loaded into running processes, which the file-level checks
  (ld.so.preload, units, profiles) cannot see: `process-library-from-writable-path`,
  `process-library-deleted` and `process-ld-preload-env`. The probe reads
  `/proc/PID/maps` and `/proc/PID/environ`; only executable mappings count, the process's
  own binary and routine package-upgrade deletions are skipped, and a preload of a
  distribution library (jemalloc, libgtk3-nocsd) is not reported. Unprivileged scans see
  only their own account's processes and now say so.
- Closed findings (false positive or resolved) reopen when they vanish and come back: the
  host's previous completed scan did not see them and they were last seen at least 24 hours
  ago (`BLADEDR_REOPEN_AFTER`, `off` to disable). A finding present on every scan stays
  closed, and so does everything on a host that was merely unreachable for a while, since
  the scan before the gap saw it. The verdict is kept, so the earlier assessment can be
  confirmed or overturned.
- A partial scan now records what the collectors could not read in the scan's `error`
  field, instead of only saying it was partial.
- Optional sudo password on a host's credential (add/edit host form and API
  `sudo_password`), sealed with the node key like the SSH secret and never returned. A
  key-authenticated account has no password to escalate with, so its scans stayed
  `partial`; the stored sudo password is used by the scan and the sensor deploy, and
  falls back to the login password of a password account when absent.
- Isolated `bladedr-atomic` artifact capture for reviewed SetUID and cap_setuid
  tests, with benign controls, exact-rule/path checks, cleanup checks and source
  provenance. Captures remain separate from the deployed training dataset.

### Fixed
- `packet-sniffer-process` was keyed by PID, so every run of the same tool opened a new
  alert (ten for one tcpdump habit). It is keyed by program; the PID stays in the evidence.
- Scans finished `partial` for reasons that said nothing about the host. The BPF evidence
  collector counted a process or fd that vanished between listing and reading as an
  incomplete collection, which on a live system is routine, and treated a missing optional
  `bpftool` as a failed scan on every host that has BPF programs. A vanished file is no
  longer an error and a missing `bpftool` is reported on each program's evidence only; a
  permission failure still makes the scan partial.
- The probe cache on scanned hosts grew by about 16 MB per released version and was never
  cleaned, contradicting "leaves nothing behind". Each scan now removes probe binaries of
  other versions and leftover rule bundles older than an hour; the sensor staging files
  that share the directory are not touched.
- File-loaded ML examples cannot count as fleet labels by supplying a production
  source name. Reviewed external imports require provenance and scenario grouping.
- Findings now expose atomic disposition actions with English labels. Closing as
  FP also writes the negative verdict; inconclusive closure excludes the finding
  from training. Remediation closure requires a confirmed positive verdict.
- ML supervision uses a separate explicit analyst verdict instead of workflow
  status. Legacy false_positive requests now explicitly write a negative verdict;
  legacy resolution requires a positive verdict, including bulk requests. The console
  provides independent assessments, audited by the API; historical verdicts default
  to unknown rather than being guessed from old status values.
- Risk scores were dominated by where a finding came from, not what it was. The rule's
  category, severity and MITRE tags were emitted as separate features on top of the
  rule itself, so a rule counted five times in a model that treats features as
  independent, and lab plants taught every finding sharing a tactic to score as an
  attack (BPF baseline drift scored 80 because of kernel-module plants). Lab rows
  also carried a `lab` source token that no real finding has, the class prior was
  the lab's own 141:54 attack-heavy ratio, and running-process executables were
  mixed into the same path class as tampered files. The model now uses the rule as
  one feature, treats lab rows as probe findings, uses a flat prior (a finding with
  no learned evidence scores 50), and separates executable and artifact path
  classes. Lab cross-validated ROC AUC rose from 0.652 to 0.740 on `dataset.jsonl`
  and from 0.685 to 0.756 on a second capture. Scores on real findings changed too:
  a long-running system daemon after a package upgrade fell from 80 to 35.
- Risk-model validation now keeps variants of each lab technique and findings from
  each fleet host in one fold. Trust also requires at least 30 confirmed fleet labels
  per class and a passing fleet-only evaluation; one fleet label can no longer unlock
  a model validated mainly on attack-range data. Historical row-split metrics are
  documented separately from the current validation protocol.
- Every IPv4 address read from `/proc/net/tcp` was reversed: 127.0.0.1 was reported as
  1.0.0.127, a Cloudflare address, in `miner-c2-outbound-connection` evidence and in
  listening sockets. The hex was decoded as bytes and then read little-endian, reversing
  it twice. IPv6 from `/proc/net/tcp6` was wrong too, being taken as a byte string
  rather than four host-order words. Detection was unaffected, since no rule matches on
  the address, but the evidence an analyst works from was not the real address.
- A non-root scan account never ran the probe as root, so every scan of a host reached
  as `ubuntu`, `dev` or similar came back `partial`, blind to `/dev/kmsg` and other users'
  processes. The poligon meanwhile ran the probe under sudo, so the risk model trained
  on what a root probe sees and scored hosts it could not see that way. The probe now
  escalates through passwordless sudo or the stored password when the account is
  allowed to, and falls back to the unprivileged scan when it is not.
- `bladedr-lab --target` deleted files it had overwritten instead of restoring them:
  a full run removed `sshd_config`, `nsswitch.conf`, `/etc/profile`, root's
  `authorized_keys`, `/var/log/auth.log` and `/run/docker.sock` from the host it ran on.
  Those plants now save the original and put it back, and a full run over SSH requires
  `--disposable`.

## [0.9.1] - 2026-07-29

Response actions did not work on any host where sudo asks for a password, which is most
of them. Upgrade if you use them.

### Fixed
- Every response playbook failed on a password-sudo host. The command was pasted straight
  after `sudo -S`, so the remote shell split it on the first `;` and sudo received only
  the fragment before it; the rest ran unprivileged with its variables unset. The failure
  surfaced as `executable mismatch; refusing` — a guard message from a guard that never
  ran, which is the worst way for a safety check to fail.
- `isolate_host` cut the SSH session it was installed over, every time, leaving the host
  filtering everything with nothing allowed and the action stuck reporting `running`. Two
  causes: rules were applied one at a time so the drop policy landed before any accept
  rule, and `ct state established` never matched a connection that predated the table.
  The ruleset now loads in a single `nft -f` transaction and carries stateless port rules
  in both directions.
- `/risk/stats` reported a figure that depended on the order rows came back from the
  database. It now averages seven seeded cross-validation passes and publishes the spread;
  a ROC AUC standard deviation above 0.10 marks the result untrustworthy whatever the
  mean. On the poligon dataset that figure ranged 0.48 to 0.82 across seeds.
- GitHub releases and Docker Hub disagreed about what a prerelease is: `v*-rc*` tags
  published as normal releases on one and prereleases on the other.

### Added
- CI gates the detections themselves: the attack-emulation range must fire every expected
  rule, and no rule may fire on a stock Debian, Ubuntu, Rocky or Alpine image. Releases
  depend on both.
- `SECURITY.md` documents the build and release trust boundary, including a third-party
  CI agent that fetches an unverified binary. That agent no longer runs in the jobs
  holding publishing credentials.

### Verified
All four response playbooks now run end to end on Rocky Linux 10.2 and Ubuntu 24.04 —
request, second-admin approval, execution, and a verified `restore_network` after
`isolate_host`. They remain Beta: two lab hosts are not a fleet.

## [0.9.0] - 2026-07-27

### Added
- Response actions: four allowlisted playbooks (`kill_process`, `disable_systemd_unit`,
  `isolate_host`, `restore_network`) run over the host's existing pinned SSH transport.
  No endpoint takes a command string — the server builds each command from validated
  parameters. Actions are dry-run unless asked otherwise.
- Two-person control on response actions. The store refuses an approval whose approver
  is the requester, in the same statement as the state transition, and audits the
  refusal. `BLADEDR_RESPONSE_ALLOW_SELF_APPROVAL=true` opts out for single-admin
  deployments; the server warns about it at startup.
- Durable scan queue: jobs are claimed with leases and renewed by a heartbeat, so
  multiple server processes can share the work and a dead worker's job is reclaimed
  rather than lost. A partial unique index keeps one active job per host, which makes
  API retries and overlapping schedules idempotent.
- Export outbox with at-least-once delivery to webhook, Elasticsearch and syslog
  targets. HTTP targets get a stable `Idempotency-Key`. Permanent failures (4xx other
  than 429) stop immediately instead of burning the retry budget; the dead-letter queue
  is readable and retryable through the API.
- Per-host sensor tokens (`/api/v1/hosts/{id}/sensor-tokens`), stored as SHA-256
  digests, individually revocable and expiring. Replaces the shared ingest token.
- Optional TOTP MFA per account. The secret is sealed with the node key; disabling MFA
  needs the password *and* a current code.
- Retention: observations, scans and audit rows can be archived after a configurable
  age, and archived rows deleted after a second one.
- `bladectl`, a script-friendly API client (`login`, `hosts`, `scans`, `findings`,
  `responses`).
- OpenAPI 3.1 spec served at `GET /openapi.yaml`, covering every `/api/v1` route.
- Store contract suite: pagination completeness, exclusive claims, lease reclamation,
  the response state machine and retention are asserted once and run against both the
  in-memory and Postgres backends. CI fails if the Postgres pass is skipped, so a
  broken service can't silently reduce coverage to the in-memory store.
- `BLADEDR_TRUSTED_PROXY_CIDRS`: forwarding headers are honoured only from listed proxy
  networks. Without it `X-Forwarded-For` is ignored, so a spoofed header can't dodge the
  login lockout or misattribute an audit entry.
- Keyset pagination on observations, so paging a large fleet can't skip or repeat rows.
- Forced password change (`POST /api/v1/me/password`, `/ui/password`). A password the
  account holder didn't choose — a generated bootstrap password, which the startup log
  keeps, or one an admin set or reset — has to be replaced before anything else works.
  Every other route returns `403` until then and the console redirects to the form.
  Self-service password change is available to every role, which also means a viewer can
  finally enrol MFA on their own account.

### Changed
- Sensors authenticate per host instead of with a shared `BLADEDR_INGEST_TOKEN`. The
  server no longer reads that variable; it survives only as the sensor-side env var the
  deploy script writes into a mode-0600 `EnvironmentFile`.
- The sensor deploy no longer passes the token in argv, where it was visible in `ps` on
  the target for the length of the deployment. It arrives over SSH stdin in a 0600 file
  that the script reads and unlinks.
- The cached probe is verified by SHA-256 before execution, not by file size — any
  same-length substitute passed the old check. The staging directory must be mode 0700
  and owned by the scan account, checked without following symlinks.
- An unknown username now costs the same bcrypt verification as a known one, so login
  latency no longer reveals which accounts exist.
- Lab dataset records must carry an explicit label. An unlabelled record used to default
  to `true_positive`, which quietly taught the model that benign-but-flagged scenarios
  were real findings.

### Upgrade notes
- **Everyone is logged out once.** Sessions used to be stored as the bearer token
  itself; they are digests now, and a plaintext token can't be converted into its own
  hash, so migration `0002` empties the session table. Sign in again after the upgrade.
  API clients holding a token need a fresh one.
- Sensor tokens are per host now. A sensor still configured with the old shared
  `BLADEDR_INGEST_TOKEN` will be rejected — mint one per host
  (`POST /api/v1/hosts/{id}/sensor-tokens`) or redeploy, which does it for you.
- Existing accounts are **not** forced to change their passwords on upgrade. Migration
  `0009` defaults the flag to false: those operators chose their passwords, and locking a
  running deployment out of its own console would be a worse failure than the one this
  prevents. It applies to accounts created or reset from 0.9.0 onward.
- Nothing else is dropped or rewritten. Hosts, scans, observations, triage state, rules,
  baselines, credentials and audit history all carry across; there is a test that seeds a
  0.1.0-era schema, upgrades it and asserts exactly that.

### Fixed
- `isolate_host` accepted `control_plane_ip` without `control_plane_port` at request
  time but refused it at execution — after a second admin had already approved the
  action. Both fields now fall back to `BLADEDR_SERVER_URL` independently.
- The store contract suite `TRUNCATE`s every table but accepted any DSN, and the README
  handed you the same one it uses for the dev server — so following the docs wiped your
  own database. It now refuses a database whose name doesn't mark it as disposable.
- The probe cache guard compared the directory mode literally against `drwx------`,
  but `ls` appends `.` for an SELinux context, so on a RHEL-derived host the staging
  directory reads `drwx------.` and the guard refused it — **no agentless scan could run
  on that family at all**. The mode is matched as a prefix now. Confirmed end to end on
  Rocky Linux 10.2 with SELinux Enforcing: a scan completes, the probe caches under its
  content hash, and a second scan reuses it. Permissive modes are still refused with the
  suffix present.

## [0.8.0] - 2026-07-10

### Added
- TLS: serve HTTPS from `BLADEDR_TLS_CERT`/`BLADEDR_TLS_KEY` (min TLS 1.2); the session
  cookie's `Secure` flag turns on automatically when TLS is enabled.
- Per-IP login rate limiting with exponential backoff, so online password guessing is
  bounded.
- eBPF policy catalog in the UI (`/ui/policies`) and API (`GET /api/v1/policies`).
- Versioned database migrations: applied files are tracked in `schema_migrations` and
  each runs once, inside its own transaction.
- Sensor event buffering: transient control-plane outages no longer drop events. The
  buffer is bounded, drains in chunks, and backs off between retries.
- Observability: `GET /readyz` (readiness, checks the store), `GET /metrics`
  (Prometheus text), and structured logging (`BLADEDR_LOG_FORMAT=json`,
  `BLADEDR_LOG_LEVEL`).
- Ingest-token rotation: `BLADEDR_INGEST_TOKEN` accepts a comma-separated list so a
  token can be rolled with no downtime. Expired sessions are pruned in the background.

### Changed
- Storage docs: the server auto-applies migrations on startup; the manual `psql` step
  is no longer needed.

## [0.1.0] - 2026-07-03

Initial release: agentless probe (CEL rules over a `/proc` snapshot), control-plane
server with REST API and web console, auth + RBAC + audit log, Postgres/pg_search
backend, baseline/drift and fleet-rarity scoring, a Naive-Bayes risk prioritiser, and
the Phase-2 eBPF sensor (Tetragon wrapper) with server-push deploy.
