# bladedr — technical design

Agentless threat hunting / DR for Linux, with an optional eBPF tier.
Inspiration: Sandfly (agentless model) + Tetragon/Kunai (eBPF telemetry).
**This is an independent implementation, not a clone** — our own code, our own data
model, with the eBPF engine drawn from open source (Tetragon, Apache-2.0).

---

## 1. Design principles

1. **Agentless is the default posture.** Every host is onboarded with
   SSH alone — zero install.
2. **eBPF is a per-host option** (`scan_only` vs `scan_plus_sensor`), enabled where
   you want hunting depth — not a global philosophy.
3. **One data model for both sources.** Findings (agentless) and events (eBPF) land
   in the same `observations` table — same tagging, scoring, dashboard and export.
   That lets the eBPF tier arrive without reworking the core.
4. **Rules are data, not code.** Agentless: YAML + CEL expressions. eBPF: native
   Tetragon TracingPolicies loaded 1:1. Add detections without recompiling.
5. **The probe is ephemeral and evaluates on-host.** It carries an embedded CEL engine; the
   server uploads it together with the current **rule bundle**, the probe evaluates
   detections on the host and returns findings (+ an optional compact snapshot for
   forensics), then exits. The binary stays cached on the host under its content hash;
   the rule bundle is removed after the scan. Rules are still data (the bundle is
   uploaded at launch) → iterate without recompiling the probe. Less data on the wire; works in
   restricted environments.
6. **PostgreSQL + pg_search (BM25) underneath.** One backend: relational config and
   secrets (transactions, encryption) plus `observations` with full-text BM25
   (pg_search/tantivy) and SQL aggregations for the dashboard. Everything sits behind
   a `store` interface → if the eBPF tier floods the system with events, the
   data-plane can be swapped to OpenSearch/ClickHouse without touching the rest.
   Stored secrets are never plaintext (NaCl sealed boxes). The
   hunting dashboard is our own (search + filters + timeline); ECS export to an
   external Kibana is optional.

---

## 2. Architecture

```
                      ┌──────────────────────────────────────────────┐
                      │                bladedr-server (Go)            │
                      │                                              │
  operator ──HTTP──►  │  REST API  ─┬─ inventory (hosts/creds)        │
   / web UI           │            ├─ scheduler (cron/interval)       │
                      │            ├─ rule bundle builder (CEL)        │
                      │            ├─ scoring + dedup + enrich          │
                      │            ├─ collections + tags              │
                      │            ├─ hunting UI (search/filter/timeline)│
                      │            └─ exporters (ECS, webhook, syslog)│
                      │                  │                            │
                      │            ┌─────┴─────┐                      │
                      │            │  store    │  PostgreSQL          │
                      │            │  (iface)  │  + pg_search (BM25)  │
                      │            └───────────┘                      │
                      └───────┬──────────────────────────┬───────────┘
                              │ SSH (pull, scheduled)     │ HTTP(S) (sensor push)
                              ▼                           ▼
                   ┌────────────────────┐     ┌──────────────────────────┐
                   │ host [scan_only]   │     │ host [scan_plus_sensor]   │
                   │                    │     │                          │
                   │ bladedr-probe      │     │ bladedr-probe (scans)    │
                   │  • static binary   │     │       +                  │
                   │  • CEL + rule      │     │ bladedr-sensor           │
                   │    bundle (smart)  │     │  • Tetragon wrapper       │
                   │  • findings(+snap) │     │  • loads operator         │
                   │  • exits after use │     │    policies 1:1           │
                   │  AGENTLESS         │     │  • event stream           │
                   └────────────────────┘     └──────────────────────────┘
```

Three binaries in a mono-repo:
- **bladedr-server** — API, scheduler, rule engine, storage, export, web UI.
- **bladedr-probe** — static, smart collector (CGO_ENABLED=0, cross-compiled for
  amd64/arm64). No runtime dependencies. It carries the embedded CEL engine; the
  server uploads it over SSH with the current **rule bundle**, the probe collects
  state, evaluates rules on the host and returns findings (+ optional compact
  snapshot), then exits.
- **bladedr-sensor** — A thin Tetragon wrapper: loads
  operator-supplied TracingPolicies 1:1, consumes Tetragon's JSON event stream, maps
  each policy hit to an observation (severity/MITRE from the policy annotations) and
  posts batches to `POST /api/v1/hosts/{id}/events` on the REST API. Optional, only for
  `scan_plus_sensor` hosts.
  Validated live (Tetragon container on a real host → sensor → observations). See `internal/sensor`, `cmd/bladedr-sensor`, `scripts/deploy-sensor.sh`, and the
  dashboard "Enable sensor" toggle (server-push deploy over SSH via `POST /hosts/{id}/sensor`).

---

## 3. Data model (PostgreSQL + pg_search)

Backend: **PostgreSQL**. Keys as `uuid`, time as `timestamptz` (UTC), structures as
`jsonb`. Config (host, credential, collection, tag, rule, schedule, export_target) is
relational and transactional. `scan` and `observation` are time-series; over the
`observation` text fields there is a **BM25 (pg_search / tantivy)** index for
full-text hunting, alongside ordinary B-tree indexes for structured filters and SQL
aggregations. Everything sits behind the `store` interface — the data-plane
(`scan`/`observation`) could be swapped to OpenSearch/ClickHouse.

### 3.1 host
| column | type | description |
|---|---|---|
| id | uuid PK | |
| hostname | text | reported by the host or assigned |
| primary_ip | text | address to connect to |
| ssh_port | int | default 22 |
| credential_id | uuid FK→credential | how to connect |
| ssh_host_key | text | pinned host key (TOFU) |
| os_name / os_version / kernel | text | detected on first scan |
| arch | text | amd64 / arm64 |
| mode | text enum | `scan_only` \| `scan_plus_sensor` |
| status | text enum | `pending` \| `online` \| `unreachable` (`disabled` is allowed by the schema but unused) |
| last_seen | datetime | last successful contact |
| created_at | datetime | |

### 3.2 credential
SSH key/password, **reusable** across hosts (one key → many machines).
| column | type | description |
|---|---|---|
| id | uuid PK | |
| name | text | label |
| username | text | SSH user |
| auth_type | text enum | `ssh_key` \| `password` (`ssh_agent` is reserved and rejected) |
| secret_ref | text | path to key / vault reference; **no plaintext stored** |
| secret_enc | blob | secret sealed to the node public key; never plaintext |
| sudo_secret_enc | blob, nullable | optional sudo password, sealed the same way; lets a key or non-root account run the probe as root |
| created_at | datetime | |

> Secret protection: secrets are sealed with a Curve25519 public key (NaCl sealed
> box, `internal/secrets`); only the node private key (`BLADEDR_NODE_KEY`) decrypts
> them, so the server database holds only ciphertext (Sandfly-style split trust).
> The API is write-only for secrets. Future: Vault/SSM via `secret_ref`.

### 3.3 collection
A set of hosts: **static** (an explicit member list) or **dynamic** (every host whose
tags are a superset of the collection's `match_tags`). Used for scoped scheduling and
filtering.
| column | type | description |
|---|---|---|
| id | uuid PK | |
| name | text | |
| description | text | |
| membership_type | text enum | `static` \| `dynamic` |
| membership_rule | json | for `dynamic`: the tags a host must carry |
| created_at | datetime | |

`collection_members` (for static): `(collection_id, host_id)`.
Dynamic membership is resolved on the fly.

### 3.4 tags
Key-value tags are a `jsonb` map on the host (`hosts.tags`); there is no tag table.

### 3.5 scan
A single agentless run against a host.
| column | type | description |
|---|---|---|
| id | uuid PK | |
| host_id | uuid FK | |
| trigger | text enum | `scheduled` \| `manual` \| `api` |
| status | text enum | `running` \| `ok` \| `partial` \| `failed` |
| probe_version | text | |
| started_at / finished_at | datetime | |
| duration_ms | int | |
| error | text | the failure when `failed`; what the collectors could not read when `partial` |
| risk_score | int | aggregated 0–100 for this scan |

### 3.6 observation — **shared findings + events table**
The key decision. An agentless finding and an eBPF event are the same record; they
differ in the `source` field.
| column | type | description |
|---|---|---|
| id | uuid PK | |
| host_id | uuid FK | |
| scan_id | uuid FK nullable | set for agentless; NULL for the eBPF stream |
| source | text enum | `agentless_probe` \| `ebpf_sensor` |
| rule_id | text | which rule fired |
| category | text | `process` \| `persistence` \| `network` \| `file` \| `kernel` \| `credential` |
| title | text | |
| severity | text enum | `info` \| `low` \| `medium` \| `high` \| `critical` |
| score | int | contribution to risk_score |
| mitre | json | `["T1620","T1059.004"]` |
| evidence | json | the proof: snapshot fragment / event payload |
| dedup_key | text | stable key — collapses repeats |
| status | text enum | `open` \| `acknowledged` \| `resolved` \| `false_positive` |
| verdict | text enum | `unknown` \| `true_positive` \| `false_positive`; independent ML assessment |
| first_seen / last_seen | datetime | |
| count | int | how many times deduplicated |

B-tree indexes: `(host_id, status)`, `(dedup_key)`, `(severity, last_seen)`, `(rule_id)`.
A **BM25 (pg_search)** index over `title` + serialized `evidence` + `rule_id` powers
full-text hunting (`GET /observations?q=...`).

### 3.7 rule
| column | type | description |
|---|---|---|
| id | text PK | e.g. `deleted-running-binary` |
| source | text enum | `builtin` \| `yaml` \| `user` \| `tetragon` |
| category | text | |
| severity | text | |
| mitre | json | |
| enabled | bool | |
| definition | json/yaml | agentless: match+CEL; tetragon: raw policy YAML |

### 3.8 schedule
| column | type | description |
|---|---|---|
| id | uuid PK | |
| name | text | |
| host_id | uuid nullable | set: this host only |
| collection_id | uuid nullable | set: the collection's hosts; neither set: all hosts |
| interval_s | int | seconds between runs |
| enabled | bool | |
| last_run / next_run | datetime | |

Implements "scan frequency" — per host, per collection or fleet-wide.

### 3.9 export_target
| column | type | description |
|---|---|---|
| id | uuid PK | |
| name | text | |
| type | text enum | `webhook` \| `elasticsearch` \| `syslog` |
| config | json | `{url, index}` or `{network, address}`; never secrets |
| secret_enc | blob, nullable | webhook bearer token or Elasticsearch API key, sealed |
| enabled | bool | |
| created_at / updated_at | datetime | |

Every enabled target receives every new observation through a durable outbox, with
retries and a dead-letter queue.

### 3.10 host_inventory
The current credential inventory of a host, replaced on every scan. Fingerprints only.
| column | type | description |
|---|---|---|
| host_id | uuid PK, FK | |
| items | json | `authorized_keys` (`account:sha256`), `password_hashes` (`account:fingerprint`), `private_keys` (`account:sha256:plain\|locked`) |
| updated_at | datetime | |

Used to find a key, a private key or a password hash shared across hosts. It is not the
baseline: that is frozen at the first scan, so a key added later would never appear in it.

---

## 4. Probe ↔ server contract

The probe is **smart**: it evaluates rules on the host. Communication is bidirectional.

**Flow:**
1. The server uploads the probe binary (unless a verified copy is cached) and the
   **rule bundle** (`rules.json`) to `/tmp/.bladedr` on the host.
2. It runs the probe with a session: `bladedr-probe --session <id> --rules rules.json
   [--emit-snapshot]`.
3. The probe collects state, evaluates the CEL rules locally, writes the **result**
   (findings, optionally a snapshot) to stdout.
4. The server reads the result, removes the bundle and disconnects.

### 4.1 Input — rule bundle (server → probe)
```json
{
  "schema": "bladedr.rulebundle/v1",
  "bundle_version": "2026-06-10T11:00:00Z",
  "rules": [
    { "id": "deleted-running-binary", "foreach": "processes",
      "when": "item.exe_deleted == true && !item.exe.startsWith(\"/memfd:\")",
      "evidence": { "pid": "item.pid", "exe": "item.exe", "comm": "item.comm" },
      "dedup": ["item.pid", "item.exe"] }
  ]
}
```
The probe knows only the match logic (CEL); metadata (severity, score, mitre) stays
on the server and is attached during enrichment — so scoring can be re-tuned without
re-scanning.

### 4.2 Output — scan result (probe → server)
```json
{
  "schema": "bladedr.scanresult/v1",
  "probe_version": "0.1.0",
  "bundle_version": "2026-06-10T11:00:00Z",
  "collected_at": "2026-06-10T12:00:00Z",
  "host": {
    "hostname": "web-01", "kernel": "6.8.0-31-generic",
    "os": "Ubuntu 24.04", "arch": "amd64", "uptime_s": 812340
  },
  "findings": [
    { "rule_id": "deleted-running-binary",
      "evidence": { "pid": 4711, "exe": "/tmp/.x/payload", "comm": "kworker/u8:2" },
      "dedup_key": "4711|/tmp/.x/payload",
      "observed_at": "2026-06-10T12:00:00Z" }
  ],
  "collector_errors": [],
  "snapshot": null
}
```
`findings[]` → the server enriches them (severity/score/mitre from the rule registry,
host context, tags) and stores them as `observations`. `collector_errors[]` allows a
partial scan (`scan.status=partial`).

### 4.3 Optional snapshot (`--emit-snapshot`) for forensics / re-evaluation
When enabled, `snapshot` holds the raw state — letting you later run NEW rules over
OLD state without re-entering the host:

```json
{
  "schema": "bladedr.snapshot/v1",
  "probe_version": "0.1.0",
  "collected_at": "2026-06-10T12:00:00Z",
  "host": { "hostname": "web-01", "kernel": "6.8.0-31-generic", "os": "Ubuntu 24.04", "arch": "amd64", "uptime_s": 812340 },
  "processes": [
    { "pid": 4711, "ppid": 1, "uid": 0, "comm": "kworker/u8:2", "exe": "/tmp/.x/payload", "exe_deleted": true }
  ],
  "persistence": {
    "cron": [{"path":"/etc/cron.d/x","line":"* * * * * curl ..."}],
    "ld_preload": {"ld_so_preload":"/etc/ld.so.preload","entries":["/tmp/evil.so"]}
  },
  "kernel_modules": [{"name":"hideproc","out_of_tree":true,"signed":false}],
  "facts": { "core_pattern": "|/usr/lib/systemd/systemd-coredump" },
  "collector_errors": []
}
```

All three contracts are versioned by the `schema` field — new collectors add fields,
they do not break older servers.

---

## 5. Agentless rule format (YAML + CEL)

Rules are evaluated by the **probe on the host** (the CEL engine is embedded in the
binary; the bundle is uploaded at launch — section 4.1). Expressions are in **CEL**
(Google Common Expression Language — a mature Go library, safe, no arbitrary code
execution). Severity/score/mitre are not in the bundle — the server attaches them at
enrichment, so scoring is re-tunable without re-scanning. Rules live in three layers,
merged by `id` (later wins): builtin (`internal/rules/builtin/`, embedded),
filesystem (`BLADEDR_RULES_DIR`), and the database (added via the API, CEL-validated).

```yaml
id: deleted-running-binary
title: "Running process whose binary was deleted from disk"
category: process
severity: high
score: 70
mitre: ["T1055", "T1620"]
# iterates a snapshot collection; 'item' is the current element. Dotted paths
# (e.g. persistence.systemd_units) are supported. Omit foreach for host-level rules.
foreach: processes
when: 'item.exe_deleted == true && !item.exe.startsWith("/memfd:")'
evidence:
  pid: item.pid
  exe: item.exe
  comm: item.comm
dedup: ["item.pid", "item.exe"]
```

Tetragon rule mapping: we do NOT translate them to CEL — we load them
natively into the sensor. TracingPolicies stay as their author wrote them; `bladedr` only
manages them, tags the resulting `observations`, and exports them. That is also why the
tier ships without policies: the format is Tetragon's, so any bundle works, and bladedr
has no reason to be the one that defines detection here.

---

## 6. REST API (`/api/v1`)

All JSON. Auth: per-user session (cookie or Bearer token) with roles; sensors use a
per-host token. The complete, tested list is `internal/api/openapi.yaml`; the main
routes are below.

### Hosts and credentials
```
POST   /hosts                      # add host {hostname, ip, ssh_port, credential_id, arch, mode}
GET    /hosts                      # ?collection=&tag=&status=
GET    /hosts/{id}
PATCH  /hosts/{id}                 # {hostname, mode, tags, ssh_port, credential_id}
DELETE /hosts/{id}
POST   /credentials                # {name, username, auth_type, secret}  (write-only secret)
GET    /credentials                # no secrets in the response
DELETE /credentials/{id}
```

### Scans
```
POST   /hosts/{id}/scans           # manual trigger; returns a queued job
GET    /scan-jobs/{id}             # queued, running, succeeded, failed
GET    /hosts/{id}/scans           # history
GET    /scans/{id}                 # status + risk_score
```

### Observations (findings + events — shared)
```
GET    /observations               # ?host=&severity=&status=&source=&rule=&q=  (q = BM25)
GET    /observations/{id}
PATCH  /observations/{id}          # {action: take_ownership|confirm_finding|close_false_positive|resolve|close_inconclusive|reopen}; legacy status OR verdict also supported
```

### Rules (user/DB-managed; merged with builtin at scan time)
```
GET    /rules                      # user/DB rules
GET    /rules/active               # merged active set actually running
POST   /rules                      # add a rule (YAML or JSON); CEL-validated
PATCH  /rules/{id}                 # {enabled}
DELETE /rules/{id}
```

### Schedules (recurring scans)
```
GET  /schedules     POST /schedules     GET/PATCH/DELETE /schedules/{id}
POST /schedules/{id}/run                 (fire now, don't wait for the tick)
```
A schedule has an interval (duration string "15m" or interval_s) and a target:
host_id (one host), collection_id (the collection's hosts), or neither (all hosts).
A background scheduler fires due schedules every BLADEDR_SCHEDULER_TICK (default
30s) and advances next_run.

### Collections & tags
```
GET/POST /collections     GET/PATCH/DELETE /collections/{id}
GET  /collections/{id}/hosts                          (resolved membership)
PUT/DELETE /collections/{id}/members/{host}           (static membership)
PATCH /hosts/{id}                                     (tags are merged; "" deletes a key)
GET  /hosts?tag=env=prod&tag=team=sec                 (filter, all must match)
```
A collection is **static** (explicit member list) or **dynamic** (`match_tags`:
a host is a member iff its tags are a superset). Used for scoped scheduling and
filtering.

### Hunting web UI
```
GET /ui  →  /ui/dashboard       (server-rendered, embedded templates, no JS build)
GET /ui/dashboard               overview: KPI cards + severity/MITRE/rule/host bar charts
GET /ui/observations           filters: q (BM25), severity, status, host; inline triage
GET /ui/hosts                  hosts + tags + open-finding counts; tag filter
POST /ui/hosts                 "+ Add host" form (seals secret, creates cred+host)
                               per-row "Scan now" button → POST /hosts/{id}/scans
```
Triage buttons PATCH an `action` to the JSON API. The store updates workflow status
and analyst verdict atomically. Resolution requires a positive verdict; reopening
preserves assessment. `Change assessment` only changes the verdict. Training reads
explicit verdicts, never workflow status. See the action table in README.

### Export — ECS / SIEM
```
GET /api/v1/export/ecs?host=&severity=&status=&rule=&q=&limit=
    → ECS NDJSON (application/x-ndjson), one JSON doc per observation
```
Maps each observation to an Elastic Common Schema alert document (event.*, rule.*,
host.*, threat.technique.id from MITRE, labels.status/source, bladedr.evidence).
Feed it to Filebeat, Logstash or any SIEM. Push targets are managed at
`/export-targets`, undeliverable records at `/export-dlq`.

### Ingest (eBPF sensor)
```
POST   /hosts/{id}/events           # event batch from the host's sensor token → observations
```

### Operational
```
GET    /healthz   /readyz   /metrics
```

---

## 7. Export (ECS)

The hunting dashboard is **our own** (Postgres + BM25). Export is an **option** for
those who want to ship data to an existing stack (Elasticsearch, Splunk, SIEM).
`observations` are mapped to the **Elastic Common Schema**:

```json
{
  "@timestamp": "2026-06-10T12:00:00Z",
  "event": { "kind": "alert", "category": ["intrusion_detection"], "severity": 73,
             "risk_score": 70, "module": "bladedr", "provider": "agentless_probe" },
  "message": "Running process whose binary was deleted from disk",
  "rule": { "id": "deleted-running-binary", "category": "process" },
  "host": { "name": "web-01", "ip": ["10.0.0.5"] },
  "threat": { "framework": "MITRE ATT&CK", "technique": { "id": ["T1055"] } },
  "labels": { "status": "open", "source": "agentless_probe" },
  "bladedr": { "evidence": { "pid": 4711, "exe": "/tmp/.x/payload" } }
}
```

The download endpoint streams NDJSON. Push targets deliver one record at a time:
an HTTP POST for a webhook, a `PUT <index>/_doc/<observation id>` for Elasticsearch,
a message over TCP or UDP for syslog. Targets have no per-target filter yet.

---

## 8. Repository layout

```
bladedr/
├── cmd/
│   ├── bladedr-server/   # control plane
│   ├── bladedr-probe/    # agentless collector
│   ├── bladedr-sensor/   # eBPF tier (Tetragon wrapper)
│   ├── bladectl/         # API client
│   ├── bladedr-lab/      # attack-emulation range
│   └── bladedr-atomic/   # reviewed external examples
├── internal/
│   ├── api/       # REST handlers, console, routing, middleware
│   ├── auth/      # passwords, TOTP, roles
│   ├── export/    # ECS mapping and push delivery
│   ├── probe/     # snapshot/bundle/result types and Linux collector
│   ├── risk/      # learned prioritiser
│   ├── rules/     # YAML loading, CEL engine, builtin/*.yaml
│   ├── scan/      # transports, scan and response orchestration, scheduler
│   ├── secrets/   # NaCl sealed-box credential protection
│   ├── sensor/    # Tetragon events to observations
│   └── store/     # store interface, PostgreSQL and memory, migrations
├── poligon/       # techniques and manifest for the range
├── scripts/  docs/
├── Dockerfile     # server image (bundles Linux probes and sensors)
└── go.mod
```

---

## 9. Status

Agentless core, scheduler, collections and tags, console, export and push targets,
response actions (Beta) and the Tetragon sensor tier (Beta) are implemented. Not done:
a TracingPolicy bundle of our own, transient eBPF over SSH, and correlation of
snapshots with events. See `docs/stability.md` for what is stable.

---

## 10. Open decisions

1. Secret storage: node key today; Vault/SSM would use `credentials.secret_ref`.
2. Data-plane swap (`scan`/`observation`) to OpenSearch/ClickHouse — the event-volume
   threshold that would justify it.

**Resolved:** storage = PostgreSQL + pg_search (BM25); probe = smart (CEL on host);
credential protection = NaCl sealed-box; SSH auth = key + password; host key = TOFU
pinning; eBPF tier = persistent Tetragon wrapper; console = server-rendered Go
templates.
