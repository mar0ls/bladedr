<p align="center">
  <img src="assets/logo.png" alt="bladedr" width="460">
</p>

<p align="center">
  <a href="https://github.com/mar0ls/bladedr/actions/workflows/ci.yml"><img src="https://github.com/mar0ls/bladedr/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://codecov.io/gh/mar0ls/bladedr"><img src="https://codecov.io/gh/mar0ls/bladedr/graph/badge.svg" alt="Coverage"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="License"></a>
  <img src="https://img.shields.io/badge/go-1.26-00ADD8" alt="Go">
</p>

Agentless threat detection and response for Linux, with an optional eBPF tier.
The agentless scanner is an independent implementation. The eBPF sensor uses
Tetragon for runtime telemetry.

<p align="center">
  <img src="assets/demo1_opt.gif" alt="bladedr web console" width="820">
</p>

**[User manual (PDF)](docs/user-manual.pdf)** — installation, daily use and operations.

See [DESIGN.md](DESIGN.md) for architecture and trust-boundary details.

<p align="center">
  <img src="assets/architecture.png" alt="bladedr architecture" width="820">
</p>

## Components

- **bladedr-probe** — static, ephemeral collector run on the target. Carries a CEL
  engine, evaluates rules against a `/proc` snapshot, returns findings. Linux-only;
  `--snapshot-file` replays a captured snapshot on any platform (tests, dev).
- **bladedr-server** — inventory, scan orchestration, rule engine, REST API, web
  console (auth + RBAC). In-memory store by default; Postgres + pg_search (BM25) for
  production (`internal/store/migrations/`).
- **bladedr-sensor** — the optional eBPF tier (Beta). Thin Tetragon wrapper: loads the
  policies, maps hits to observations, posts them to the server. Deployed over SSH,
  runs as a systemd unit.
- **bladectl** — script-friendly API client: `login`, `hosts`, `scans`, `findings`,
  `responses`, `risk`. Reads `BLADEDR_SERVER_URL` and `BLADEDR_TOKEN`; `login` also takes the password from
  `BLADEDR_PASSWORD` so it need not appear on a command line.

Scanning runs over SSH: sealed credential store, `SSHTransport` in
`internal/scan/ssh.go`, host keys pinned on first use. Rules are YAML + CEL
(`internal/rules/builtin/`), overridable via `BLADEDR_RULES_DIR` or the API/UI.
Baseline/drift, fleet-rarity and a risk model sit on top of the raw observations;
ECS/JSON export feeds a SIEM.

## Quick start

<p align="center">
  <img src="assets/demo.gif" alt="bladedr CLI demo" width="820">
</p>

```sh
make build               # server, probe and CLI
make demo                # scan against the bundled malicious snapshot
make build-probe-linux   # cross-compile the static probe for Linux
```

Manual startup:

```sh
BLADEDR_ADMIN_PASSWORD=dev-password \
BLADEDR_PROBE_BIN=./bin/bladedr-probe \
BLADEDR_PROBE_EXTRA="--snapshot-file testdata/malicious-snapshot.json" \
  ./bin/bladedr-server
```

In another shell:

```sh
TOKEN=$(curl -fsS -X POST localhost:8080/api/v1/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"dev-password"}' |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
AUTH="Authorization: Bearer $TOKEN"

HOST_ID=$(curl -fsS -H "$AUTH" -H 'content-type: application/json' \
  -X POST localhost:8080/api/v1/hosts \
  -d '{"hostname":"web-01","primary_ip":"10.0.0.5"}' |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
curl -H "$AUTH" -X POST "localhost:8080/api/v1/hosts/$HOST_ID/scans"
curl -H "$AUTH" "localhost:8080/api/v1/observations?host=$HOST_ID"
curl -H "$AUTH" "localhost:8080/api/v1/observations?q=rootkit"
```

## Storage

In-memory by default. For Postgres, point `BLADEDR_DATABASE_URL` at a ParadeDB
instance — the server applies the embedded, versioned migrations on startup (tracked
in `schema_migrations`, so each runs once):

```sh
docker compose up -d
BLADEDR_DATABASE_URL=postgres://bladedr:bladedr@localhost:5432/bladedr ./bin/bladedr-server
```

Both backends implement `store.Store`. Keyset pagination completeness, exclusive job
claims, lease reclamation, the response-action state machine and retention are
asserted once in `internal/store/contract_test.go` and run against both, so the
production backend is not the least-tested one. The Postgres pass needs a live
database; CI runs it and fails if it skips.

The suite `TRUNCATE`s every table between cases, so it needs a scratch database — not
the one above that you run the server against. It refuses any database whose name
doesn't contain `test`, because the two DSNs otherwise differ by nothing and wiping your
dev data is a silent, one-keystroke mistake:

```sh
docker compose up -d
docker compose exec db createdb -U bladedr bladedr_test    # once
BLADEDR_TEST_DATABASE_URL=postgres://bladedr:bladedr@localhost:5432/bladedr_test \
  go test ./internal/store/
```

A case that fails on exactly one backend means that backend is wrong.

## Config

| var | default | meaning |
|-----|---------|---------|
| `BLADEDR_ADDR` | `:8080` | listen address |
| `BLADEDR_PROBE_BIN` | `bladedr-probe` | probe binary for LocalTransport |
| `BLADEDR_RULES_DIR` | (builtin) | load rules from a dir instead of embedded |
| `BLADEDR_PROBE_EXTRA` | – | extra probe args (dev/testing) |
| `BLADEDR_DATABASE_URL` | – | Postgres DSN; unset = in-memory |
| `BLADEDR_NODE_KEY` | (ephemeral) | base64 node key for credential sealing (`-keygen` mints one) |
| `BLADEDR_PROBE_LINUX_AMD64` | – | linux/amd64 probe path (SSH scanning) |
| `BLADEDR_PROBE_LINUX_ARM64` | – | linux/arm64 probe path (SSH scanning) |
| `BLADEDR_SENSOR_LINUX_AMD64` | – | linux/amd64 sensor path for server-side deployment |
| `BLADEDR_SENSOR_LINUX_ARM64` | – | linux/arm64 sensor path for server-side deployment |
| `BLADEDR_POLICY_DIR` | – | Tetragon policy directory used for sensor deployment |
| `BLADEDR_INGEST_TOKEN` | – | per-host bearer token the sensor sends events with (set by deployment in the sensor's env file; read by `bladedr-sensor`, not the server) |
| `BLADEDR_SERVER_URL` | – | control-plane URL reachable from deployed sensors |
| `BLADEDR_ADMIN_USER` | `admin` | initial administrator username |
| `BLADEDR_ADMIN_PASSWORD` | (generated) | initial admin password |
| `BLADEDR_RESPONSE_ALLOW_SELF_APPROVAL` | `false` | let one admin both request and approve a response action (see [Response actions](#response-actions)) |
| `BLADEDR_TLS_CERT` | – | PEM cert path; with `_KEY` serves HTTPS and auto-sets Secure cookies |
| `BLADEDR_TLS_KEY` | – | PEM private key path (pairs with `BLADEDR_TLS_CERT`) |
| `BLADEDR_SECURE_COOKIES` | `false` | force the `Secure` flag on session cookies (implied by TLS) |
| `BLADEDR_TRUSTED_PROXY_CIDRS` | – | comma-separated proxy networks allowed to supply forwarding headers |
| `BLADEDR_TRUSTED_ORIGINS` | – | extra browser origins allowed to send changes; only needed if a proxy rewrites `Host` |
| `BLADEDR_LOG_FORMAT` | `text` | `json` for structured logs (log aggregators) |
| `BLADEDR_LOG_LEVEL` | `info` | `debug` to include health/metrics scrapes and detail |
| `BLADEDR_SCAN_WORKERS` | `4` | concurrent scan workers, range 1–128 |
| `BLADEDR_SCAN_TIMEOUT` | `5m` | deadline for one queued scan |
| `BLADEDR_SCHEDULER_TICK` | `30s` | schedule polling interval |
| `BLADEDR_EXPORT_WORKERS` | `2` | concurrent export workers, range 1–32 |
| `BLADEDR_RISK_DATASET` | `poligon/dataset.jsonl` | labelled JSONL dataset; missing file disables lab samples |
| `BLADEDR_RISK_AUGMENT` | `false` | enable deterministic class balancing for model training |
| `BLADEDR_REOPEN_AFTER` | `24h` | a closed (false positive / resolved) finding that was absent from a scan and returns after this long reopens; `off` disables |
| `BLADEDR_RETENTION_OBSERVATIONS` | disabled | observation archive age; minimum `1h` |
| `BLADEDR_RETENTION_SCANS` | disabled | scan archive age; minimum `1h` |
| `BLADEDR_RETENTION_AUDIT` | disabled | audit archive age; minimum `1h` |
| `BLADEDR_RETENTION_ARCHIVE` | disabled | archive deletion age; minimum `1h` |

## Deploy

The server runs anywhere; scan targets are always Linux (over SSH). **Step-by-step
install (Docker Compose or binaries + systemd), first steps, TLS, backups and upgrades:
[docs/deployment.md](docs/deployment.md).**

```sh
docker run --rm mar0ls/bladedr:0.9.10 -keygen     # mint BLADEDR_NODE_KEY once, back it up
docker run -p 127.0.0.1:8080:8080 \
  -e BLADEDR_DATABASE_URL=postgres://… -e BLADEDR_NODE_KEY=… mar0ls/bladedr:0.9.10
```

That is the whole agentless product: the image carries the probe for linux/amd64 and
linux/arm64 and uploads it over SSH itself, and the ~90 builtin rules are compiled into
the binary. Nothing needs to be cloned from here to scan a host. Two things do come from
outside the image:

- **A database.** Without `BLADEDR_DATABASE_URL` state is in memory and gone on restart.
  ParadeDB, not stock Postgres — free-text search uses its BM25 index.
- **eBPF policies**, if you want the sensor tier. `/etc/bladedr/policies` in the image is
  deliberately empty; mount your own bundle at it (see [eBPF tier](#ebpf-tier)).

[docs/compose.example.yml](docs/compose.example.yml) is a complete stack — control plane
plus database — with the node key and database password required rather than defaulted,
so it refuses to start half-configured instead of coming up with an example password
guarding your sealed SSH credentials. It serves plaintext HTTP on loopback, for use
behind a reverse proxy. [docs/compose.tls.example.yml](docs/compose.tls.example.yml) is
the same stack with bladedr serving HTTPS itself, using a self-signed certificate it
generates on first start.

Pin the version. `latest` moves on the next release, and this is the component holding
SSH access to your fleet.

Monitored hosts need SSH, a writable `/tmp` and `flock` (util-linux); root or sudo is
optional but gives complete scans. The full list is in
[docs/deployment.md](docs/deployment.md#requirements).

Operational endpoints (unauthenticated, for probes/scrapers): `GET /healthz`
(liveness), `GET /readyz` (readiness — checks the store is reachable), `GET /metrics`
(Prometheus text: request counts by method/status + a latency summary).
The HTTP listener applies a 10-second header timeout, 30-second request-read timeout,
5-minute response-write timeout and 2-minute idle timeout.

Detection coverage vs the Linux ATT&CK / EDR-T matrix: [COVERAGE.md](COVERAGE.md).

Which parts are stable enough to build on — and which are Beta or experimental — is in
[docs/stability.md](docs/stability.md). Response actions and the eBPF tier are Beta;
risk scoring is experimental.

## Rules

Rules are data (YAML + CEL), not code — author detections without recompiling. The
active set merges three layers, later wins (a user rule can override or, with
`enabled: false`, disable a builtin of the same id):

1. Builtin — embedded in the binary (`internal/rules/builtin/`).
2. Filesystem — `BLADEDR_RULES_DIR=/path` for versioned rule packs.
3. Database — POST a rule via API/UI; CEL-validated, active on the next scan.

```sh
curl -H "$AUTH" -X POST :8080/api/v1/rules --data-binary '
id: my-loader-watch
title: "Process named loader"
category: process
severity: medium
foreach: processes
when: '\''item.comm == "loader"'\''
evidence: { pid: item.pid, comm: item.comm }'

curl -H "$AUTH" :8080/api/v1/rules
curl -H "$AUTH" :8080/api/v1/rules/active
curl -H "$AUTH" -X PATCH :8080/api/v1/rules/my-loader-watch -d '{"enabled":false}'
curl -H "$AUTH" -X DELETE :8080/api/v1/rules/my-loader-watch
```

A rule is an optional `foreach` collection (dotted paths like
`persistence.systemd_units` work), a CEL `when`, and `evidence`/`dedup` expressions.
Snapshot fields: `processes`, `listening_sockets`, `persistence.*` (cron,
systemd_units, authorized_keys, ld_preload), `kernel_modules`, `suspicious_files`,
`accounts`, `kernel_log`, `pam_modules`, `pth_files`, `immutable_files`,
`hidden_modules`, `facts.*`.

## Baseline and drift

bladedr keeps a per-host baseline of stable state (listening ports, kernel modules,
accounts, authorized keys, cron, systemd units). The first scan sets it; later scans
diff against it and raise `baseline-new-*` for anything new — a new UID-0 account, a
new listener, a new key.

Fleet-rarity scoring complements it: an item present on a tiny fraction of the fleet
raises a low-severity `fleet-rare-*` lead. Both are deterministic, no training data.

```sh
curl -H "$AUTH" ":8080/api/v1/hosts/$HOST_ID/baseline"
curl -H "$AUTH" -X DELETE ":8080/api/v1/hosts/$HOST_ID/baseline"   # reset; next scan re-establishes it
```

## Risk scoring

A multinomial Naive Bayes model (`internal/risk`, pure Go) ranks open findings by how
likely they are to be confirmed as actionable. Training uses the independent
`verdict` field: `true_positive` or `false_positive`. `unknown` is excluded.
Workflow status (`open`, `acknowledged`, `resolved`, `false_positive`) does not
provide a training label. The model uses structural
features only: the rule, where the finding came from, and the shape of the artifact
(`path:tmp` vs `path:home`, `exe:system`, `uid:root`, a hidden path component, a
world-readable private key, …), never attacker-controlled names or paths. Category,
severity and MITRE tags are not features: the rule fixes them, and counting them as well
counted the rule several times over. The class prior is flat, so a finding the model has
no evidence about scores 50 rather than the labelled set's own balance. It learns
techniques, not literal IOCs. It ranks; it does not detect.

`/risk/stats` cross-validates with grouped folds and reports ROC AUC, balanced accuracy,
precision, recall and Brier score — enough to tell you whether the labelled set is
big/balanced/separable enough to trust. It also fits a class-weighted logistic
regression over the identical folds and returns its figures as `logistic`, so the
challenger can be compared with the production scorer without changing what scores
findings. Each class is loaded independently, up to 5k
recent observations, so a backlog of untriaged alerts can't crowd out the labels. Until
both classes exist, scoring falls back to the rule's static score.

Seven seeded partitions report the mean and spread; they are not independent
acceptance tests. Lab variants stay together by technique/scene, and fleet
findings stay together by host. Trust requires at least 30 fleet labels per
class and passing fleet-only validation, in addition to the model's other gates.
See [validation](docs/ml-validation.md) for grouping and limitations.
File-loaded examples never count as fleet labels.

The **Risk queue** page (`/ui/risk`) is the ranked view. It scores every open
finding that matches the filter and shows the 200 with the highest priority. A
stable 1-in-5 sample goes to a separate table (up to 50 rows) with the priority
hidden. Only verdicts on that sample are recorded as **blind**, from either the
queue or the Findings page. `/risk/stats` reports out-of-fold agreement on them
in the `blind_*` figures. An API client that displayed a priority must omit the
`blind` flag; its verdicts still train the model but do not count toward the
agreement sample.

For offline experiments — a different scorer, or a pretrained tabular model —
export the labelled corpus and benchmark it without touching the server's
scoring path. The export is admin-only and omits raw evidence; `--redact` replaces
the identifiers with per-export HMACs that keep grouping and rule features
consistent within the file:

```sh
bladectl risk export --out risk-export.jsonl
bladectl risk export --redact --out risk-export-redacted.jsonl
python3 scripts/risk_benchmark.py risk-export.jsonl --models naive_bayes,logreg,forest,tabpfn
python3 scripts/risk_benchmark.py risk-export.jsonl \
  --ablate-prefix rule: --leave-one-rule-out
```

See [offline benchmark](docs/risk-benchmark.md) for the format, the grouped
split, the rule identity ablation and what such a result can and cannot prove.

`bladectl risk model export --out risk-model.json` archives the fitted Naive
Bayes counts with the feature schema and training-set provenance. It is a
per-deployment artifact, admin-only, and not a model to publish as a public
default; see [model artifact](docs/risk-model.md).

`/risk/stats` also returns `rules`: per-rule labelled counts, the positive share,
the static score and the fleet-only figures. That is the deterministic baseline the
model is measured against. A rule triaged under one label only is a lookup entry;
a rule triaged both ways is where instance features can add anything.

The Findings page applies these actions with one atomic status/verdict update:

| Button | Status | Verdict |
| --- | --- | --- |
| Take ownership | acknowledged | unchanged |
| Confirm finding | acknowledged | true_positive |
| Close as FP | false_positive | false_positive |
| Resolved after remediation | resolved | unchanged; requires true_positive |
| Close inconclusive | resolved | unknown |
| Reopen | open | unchanged |

`Change assessment` exposes ML-only controls; these do not close findings.
Closing inconclusive records insufficient evidence, not a clean bill of health.
Taking ownership tracks investigation; it does not assign a user to the finding.
Verdict changes require operator/admin access and are audited. Scans preserve
existing assessments; resolving a confirmed finding keeps its training label.

```sh
curl -H "$AUTH" -H 'Content-Type: application/json' -X PATCH \
  ":8080/api/v1/observations/$OBS_ID" -d '{"verdict":"true_positive"}'
```

For a combined action send `{"action":"close_false_positive"}`. Do not mix
`action`, `status` and `verdict` in a PATCH. Legacy status and bulk requests map
to these same actions: false_positive also writes the negative verdict; resolved
requires a positive verdict; open and acknowledged preserve assessment.
Bulk updates are best-effort and return the number updated; rejected rows remain
unchanged. Migration 0010 sets old
verdicts to `unknown`; review historical decisions before relabelling them.
BPF evidence collection and its limits are described in
[BPF evidence](docs/bpf-evidence.md).

`BLADEDR_RISK_AUGMENT` oversamples the minority class, but only when fitting the
scorer — the CV folds stay on real observations. Augmenting before the split would put
synthetic near-duplicates of a held-out row into training and quietly inflate every
number on that page.

Worth being honest about what the metrics mean: the labels are analyst decisions, and
the analyst was looking at this model's ranking when they made them. So the numbers
measure agreement with past triage, not ground truth, and a rule nobody ever triages
contributes nothing either way. That's the reason ranking and detection stay separate —
a badly calibrated model reorders your queue, it never makes a finding disappear.

A clean fleet yields few positives, so the model can also train on the attack-emulation
range ([poligon/](poligon/)): `make lab` plants known techniques and writes
`poligon/dataset.jsonl`. Set `BLADEDR_RISK_DATASET` to mix them in; `/risk/stats`
reports the prod-vs-lab split.

```sh
curl -H "$AUTH" :8080/api/v1/risk/stats
curl -H "$AUTH" :8080/api/v1/risk/observations
```

## Response actions

Containment runs over the host's existing pinned SSH transport. There is no generic
command endpoint: a request names one of four playbooks, and the server builds the
command from validated parameters.

| Playbook | Effect | Parameters |
|---|---|---|
| `kill_process` | `SIGTERM` after confirming `/proc/<pid>/exe` still resolves to `expected_exe` | `pid`, `expected_exe` (absolute) |
| `disable_systemd_unit` | `systemctl disable --now <unit>` | `unit` (matching `[A-Za-z0-9_.@-]{1,200}`) |
| `isolate_host` | nftables table `inet bladedr_response` with a default-drop policy on input, output and forward, keeping SSH, the control plane, DHCP and IPv6 neighbour discovery; containers and routed traffic lose the network | `control_plane_ip` (literal), `control_plane_port` — either may be omitted and is taken from `BLADEDR_SERVER_URL` |
| `restore_network` | drops only the `bladedr_response` table | – |

Actions are created `pending`, and `dry_run` unless `dry_run:false` is passed. Nothing
reaches the host until a second administrator approves: an approval whose approver
equals the requester is refused with `409` and recorded in the audit log. Rejection is
terminal and does not contact the host; the requester may withdraw their own request.

`BLADEDR_RESPONSE_ALLOW_SELF_APPROVAL=true` relaxes this for deployments with one
administrator, at the cost of making a single admin session sufficient to run
root-level commands fleet-wide. The server logs a warning at startup when it is set.

The `expected_exe` check is re-evaluated on the host at execution time, so a PID
recycled between triage and approval is not killed. `isolate_host` refuses a DNS name
for the control plane — from either the parameter or the server URL — because
resolution is the first thing to break under a default-drop policy, and a host that
can't reach the control plane is a host you've lost.

```sh
ACTION=$(curl -fsS -H "$AUTH" -H 'content-type: application/json' \
  -X POST :8080/api/v1/responses \
  -d "{\"host_id\":\"$HOST_ID\",\"playbook\":\"kill_process\",
       \"params\":{\"pid\":\"4242\",\"expected_exe\":\"/usr/bin/xmrig\"},\"dry_run\":false}" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')

# From a different admin account:
curl -H "$AUTH2" -X POST ":8080/api/v1/responses/$ACTION/approve"
curl -H "$AUTH2" -X POST ":8080/api/v1/responses/$ACTION/reject" \
  -H 'content-type: application/json' -d '{"reason":"wrong host"}'
curl -H "$AUTH" ":8080/api/v1/responses/$ACTION"
```

The same flow through `bladectl`:

```sh
bladectl responses request --host "$HOST_ID" --playbook kill_process \
  --param pid=4242 --param expected_exe=/usr/bin/xmrig --execute
bladectl responses approve "$ACTION"          # must be a different admin
bladectl responses reject --reason "wrong host" "$ACTION"
```

## eBPF tier

Agentless scans see the artifact at rest; the sensor sees the act in real time (exec,
injection, container escape, fileless, C2). `bladedr-sensor` wraps
[Tetragon](https://github.com/cilium/tetragon): it loads TracingPolicies, consumes
Tetragon's JSON stream, maps each hit to an observation (severity/MITRE from the policy
annotations) and posts batches. These land in the same `observations` table
(`source=ebpf_sensor`), so they flow through triage, the risk model, the UI and export
unchanged. A host is `scan_only` or `scan_plus_sensor`.

**You supply the policies.** bladedr does not ship a bundle yet — one written and tested
against real kernels is planned for a later release. Until then, point
`BLADEDR_POLICY_DIR` at a directory of your own Tetragon TracingPolicy YAML:

```yaml
# policies/exec-from-tmp.yaml — any *.yml or *.yaml in the directory is picked up
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: exec-from-tmp
spec:
  kprobes:
    - call: "security_bprm_check"
      # …
```

The sensor reads the policy's own metadata for severity and MITRE mapping, so what a hit
looks like in bladedr is decided in the policy, not in bladedr. Without a policy
directory the sensor has nothing to load and the tier is simply off; agentless scanning
is unaffected.

```sh
make sensor
BLADEDR_TOKEN="$TOKEN" \
BLADEDR_SERVER=https://bladedr.example \
BLADEDR_POLICY_DIR=./policies \
  scripts/deploy-sensor.sh user@host "$HOST_ID"
curl -H "$AUTH" ':8080/api/v1/observations?source=ebpf_sensor'
```

Needs Docker and a BTF-capable kernel (Tetragon runs as a privileged container). All
detection logic lives in the policies; the sensor only forwards events. The
server-push path installs to `/opt/bladedr` and runs the sensor as a systemd unit
(`Restart=always`, token in a mode-0600 `EnvironmentFile`, never in argv).

Tetragon validates the whole bundle at load and aborts on any single failure, so a
policy referencing a kprobe symbol your kernel doesn't export takes the rest down with
it. `deploy-sensor.sh` works around this by checking each non-syscall symbol against
`/proc/kallsyms` on the target and setting aside the ones that won't load.

A sensor finding records the process (binary, arguments, parent), the arguments the
policy captured (`policy_args`) and, when one of them is a file or a remote endpoint,
that as `target`. Findings are deduplicated by policy, calling binary and target. After
100 distinct targets for one policy and binary the rest collapse into a single
`(more targets)` finding until the sensor restarts.

## Auth and roles

Console and API require auth. A fresh install creates an admin account (password from
`BLADEDR_ADMIN_PASSWORD`, or generated and printed once). Sign in at `/ui/login`; the
session works as a cookie (UI) or `Authorization: Bearer <token>` (API).

A password you didn't choose has to be replaced before the account can do anything else.
That covers a generated bootstrap password — it goes to the startup log, so it also lives
in scrollback and journald — plus any account an admin created or reset, where two people
know the password. Until it's changed, every route answers `403` except the change
itself, and the console redirects to `/ui/password`. A password you set through
`BLADEDR_ADMIN_PASSWORD` is already yours, so it isn't forced.

```sh
curl -H "$AUTH" -X POST :8080/api/v1/me/password \
  -H 'content-type: application/json' \
  -d '{"current_password":"…","new_password":"…"}'    # 204, flag cleared
```

Roles: admin (everything + users/credentials/response decisions), operator (read +
triage/scan/rules/sensor), viewer (read-only). Only admins create users, assign
roles and attach a stored credential to a host through the API; an operator adding a
host in the console supplies the secret with it. eBPF sensors authenticate machine-to-machine with a per-host token minted at
`/api/v1/hosts/{id}/sensor-tokens` — the server keeps only the digest, so the table is
useless to anyone who reads it. Security events (logins, user/role changes, sensor
deploys, RBAC denials, blocked self-approvals) go to an audit log — `GET
/api/v1/audit` or the admin Audit page.

TOTP is optional per account, enrolled from the console (`/api/v1/me/mfa/setup`, then
`/confirm` with a code). The shared secret is sealed with the node key, so MFA only
works where `BLADEDR_NODE_KEY` is set. Turning MFA off needs the password *and* a
current code, so a hijacked session can't quietly strip it.

```sh
curl -X POST :8080/api/v1/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"…"}'
curl -H "Authorization: Bearer <token>" :8080/api/v1/hosts
```

Cookies are `HttpOnly` + `SameSite=Lax`, and `Secure` once TLS is on. Changes sent by a
browser from another origin are refused, so a foreign page cannot act in an open session
or sign someone in. Failed logins
are rate-limited per source IP (a short lockout that backs off on repeated failures),
so online password guessing is bounded. An unknown username still costs a full bcrypt
verification, otherwise login timing would tell an attacker which accounts exist. Keep
the deployment's env file private — `.env` next to the compose file, `.bladedr.env`
from `make deploy`, or the systemd `EnvironmentFile` (all mode 0600) — it holds the
node key.

## Credentials and SSH

Credentials are sealed with a Curve25519 key (NaCl sealed box); only the node key
(`BLADEDR_NODE_KEY`) decrypts them, so the DB never holds usable secrets. Secrets are
write-only via the API. SSH host keys are pinned on first use.

### Agentless execution model

A scan opens an SSH session, drops a static probe in `/tmp/.bladedr/` at mode 0700,
runs it, and leaves nothing behind. The probe reads a `/proc` snapshot, evaluates the
rules locally and prints JSON. Root widens what it can collect but isn't required.
Tetragon is the only thing that stays resident, and only on hosts you opt in.

A non-root scan account runs the probe through sudo when it may: passwordless sudo, or
`sudo -S` with the host's stored sudo password (for a password credential, its login
password when no sudo password is set). Without root the probe cannot open `/dev/kmsg` or read other users' processes, and the
scan comes back `partial`. An account with no sudo rights still gets that unprivileged
scan; the check uses `sudo -l`, so it logs no sudoers incident. Under sudo the probe
and rule bundle are first copied into a root-owned temp dir and re-hashed there, so
whoever holds the scan account — without its sudo password — cannot swap the cached
binary and be handed root by the next scan.

Before launching the probe the scan takes a host-side `flock`, so a reclaimed queue
lease can't start a second privileged collector next to the first; a host without
`flock` fails the scan instead of running unlocked.

The probe is cached under its sha256 so repeat scans skip the multi-MB upload. Each
scan removes probes of other versions and leftover rule bundles older than an hour, so
the cache holds one probe (about 17 MB), not one per release. On a host that may
already be compromised that cache is a code-execution path, and `/tmp` is
world-writable, so two checks gate it:

- the staging directory must be mode `0700` and owned by the scan account, checked
  with a non-dereferencing `ls -ld` so a symlink at the path is rejected;
- the cached binary is verified by SHA-256, not by size — a same-length substitute
  passes a size check. An entry that cannot be verified is re-uploaded, not trusted.

Without both, a local unprivileged user could pre-create `/tmp/.bladedr`, plant a
binary at the predictable path and have the next scan run it as the scan account.

The control plane holds SSH access to monitored hosts and must be treated as a
privileged system. Stored credentials are sealed with `BLADEDR_NODE_KEY`, which is
kept outside the database, and SSH host keys are pinned on first use. Use a
least-privilege SSH account when full `/proc` visibility is not required.

```sh
./bin/bladedr-server -keygen           # mint BLADEDR_NODE_KEY
CREDENTIAL_ID=$(curl -fsS -H "$AUTH" -H 'content-type: application/json' \
  -X POST :8080/api/v1/credentials \
  -d '{"username":"root","auth_type":"ssh_key","secret":"<PEM>"}' |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
HOST_ID=$(curl -fsS -H "$AUTH" -H 'content-type: application/json' \
  -X POST :8080/api/v1/hosts \
  -d "{\"primary_ip\":\"10.0.0.5\",\"ssh_port\":22,\"credential_id\":\"$CREDENTIAL_ID\"}" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
curl -H "$AUTH" -X POST ":8080/api/v1/hosts/$HOST_ID/scans"
```
