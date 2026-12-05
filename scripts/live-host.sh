#!/usr/bin/env bash
# Live-host check: runs bladedr against the Linux machine it runs on, end to end.
#
#   BLADEDR_LIVE_DISPOSABLE=1 scripts/live-host.sh
#
# 1. Root scan over SSH of a host added without an architecture.
# 2. Server-push sensor deploy with real Tetragon (scripts/live/policies), and sensor
#    findings that name their target (an exec from /tmp, a read of /etc/shadow).
# 3. Response actions approved by a second admin: kill_process and
#    disable_systemd_unit (isolate_host is left out: it would cut the runner off).
# 4. Sensor disable, checked on the host.
# 5. A fleet of LIVE_FLEET (default 20) sshd containers scanned on a schedule while
#    every CPU is kept busy.
#
# It changes the host: creates a user with passwordless sudo, starts Tetragon, installs
# and removes systemd units, and loads the CPUs. Run it only on a throwaway machine
# (a CI runner or a VM); it refuses without BLADEDR_LIVE_DISPOSABLE=1.
set -euo pipefail
cd "$(dirname "$0")/.."

[ "${BLADEDR_LIVE_DISPOSABLE:-}" = 1 ] || { echo "refusing: this changes the host; set BLADEDR_LIVE_DISPOSABLE=1 on a throwaway machine" >&2; exit 2; }
[ "$(uname -s)" = Linux ] || { echo "needs Linux" >&2; exit 2; }
need="docker jq curl sudo ssh-keygen"
[ "${LIVE_SKIP_BUILD:-}" = 1 ] || need="$need go make"
for c in $need; do command -v "$c" >/dev/null || { echo "missing: $c" >&2; exit 2; }; done

FLEET=${LIVE_FLEET:-20}
PORT=18390
B=http://127.0.0.1:$PORT
WORK=$(mktemp -d)
SCAN_USER=bladedr-live
ADMIN_PW="live-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
case $(uname -m) in x86_64) ARCH=amd64 ;; aarch64) ARCH=arm64 ;; *) echo "unsupported $(uname -m)" >&2; exit 2 ;; esac
SERVER_PID=""
VICTIM_PID=""
LOAD_PIDS=""

step() { printf '\n==> %s\n' "$*"; }
fail() {
  echo "FAIL: $*" >&2
  echo "--- server log (tail)" >&2
  tail -n 40 "$WORK/server.log" >&2 || true
  exit 1
}

cleanup() {
  set +e
  [ -n "$LOAD_PIDS" ] && kill $LOAD_PIDS 2>/dev/null
  [ -n "$VICTIM_PID" ] && sudo kill "$VICTIM_PID" 2>/dev/null
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  docker ps -aq --filter label=bladedr-live | xargs -r docker rm -f >/dev/null
  sudo docker rm -f bladedr-tetragon >/dev/null 2>&1
  sudo systemctl disable --now bladedr-sensor bladedr-live-dummy >/dev/null 2>&1
  sudo rm -f /etc/systemd/system/bladedr-sensor.service /etc/systemd/system/bladedr-live-dummy.service /etc/sudoers.d/bladedr-live
  sudo systemctl daemon-reload
  sudo userdel -r "$SCAN_USER" >/dev/null 2>&1
  sudo rm -rf /opt/bladedr /tmp/bladedr-live-exec
  rm -rf "$WORK"
}
trap cleanup EXIT

# api METHOD PATH [JSON]: prints the body, fails the run on a non-2xx answer.
api() {
  local method=$1 path=$2 body=${3:-} code
  code=$(curl -sS -o "$WORK/resp" -w '%{http_code}' -X "$method" -H "Authorization: Bearer $TOKEN" \
    -H 'content-type: application/json' ${body:+--data "$body"} "$B$path")
  [ "${code:0:1}" = 2 ] || fail "$method $path -> HTTP $code: $(cat "$WORK/resp")"
  cat "$WORK/resp"
}

# wait_for SECONDS DESCRIPTION COMMAND...: retries the command once a second.
wait_for() {
  local limit=$1 what=$2
  shift 2
  for _ in $(seq "$limit"); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  fail "timed out after ${limit}s waiting for: $what"
}

scan_and_wait() { # host id -> prints the finished scan as JSON
  local job status
  job=$(api POST "/api/v1/hosts/$1/scans" | jq -r .id)
  for _ in $(seq 180); do
    status=$(api GET "/api/v1/scan-jobs/$job")
    case $(jq -r .status <<<"$status") in
      succeeded) api GET "/api/v1/scans/$(jq -r .scan_id <<<"$status")"; return 0 ;;
      failed) fail "scan job failed: $(jq -r .error <<<"$status")" ;;
    esac
    sleep 1
  done
  fail "scan of $1 did not finish"
}

if [ "${LIVE_SKIP_BUILD:-}" = 1 ]; then
  step "using prebuilt binaries in bin/ ($ARCH)"
else
  step "build ($ARCH)"
  make build build-probe-linux sensor >/dev/null
fi

step "scan account and sshd"
if ! systemctl list-unit-files ssh.service sshd.service 2>/dev/null | grep -q '^ssh'; then
  sudo apt-get update -qq && sudo apt-get install -y -qq openssh-server >/dev/null
fi
sudo systemctl start ssh 2>/dev/null || sudo systemctl start sshd
sudo useradd -m -s /bin/bash "$SCAN_USER"
echo "$SCAN_USER ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/bladedr-live >/dev/null
sudo chmod 0440 /etc/sudoers.d/bladedr-live
ssh-keygen -q -t ed25519 -N '' -f "$WORK/key"
sudo install -d -m 0700 -o "$SCAN_USER" -g "$SCAN_USER" "/home/$SCAN_USER/.ssh"
sudo install -m 0600 -o "$SCAN_USER" -g "$SCAN_USER" "$WORK/key.pub" "/home/$SCAN_USER/.ssh/authorized_keys"

step "server"
NODE_KEY=$(./bin/bladedr-server -keygen | sed -n 's/^BLADEDR_NODE_KEY=//p')
BLADEDR_ADDR=127.0.0.1:$PORT BLADEDR_NODE_KEY=$NODE_KEY BLADEDR_ADMIN_PASSWORD=$ADMIN_PW \
  BLADEDR_PROBE_LINUX_AMD64=bin/bladedr-probe.linux-amd64 BLADEDR_PROBE_LINUX_ARM64=bin/bladedr-probe.linux-arm64 \
  BLADEDR_SENSOR_LINUX_AMD64=bin/bladedr-sensor.linux-amd64 BLADEDR_SENSOR_LINUX_ARM64=bin/bladedr-sensor.linux-arm64 \
  BLADEDR_POLICY_DIR=scripts/live/policies BLADEDR_SERVER_URL=$B BLADEDR_SCHEDULER_TICK=2s BLADEDR_SCAN_WORKERS=8 \
  ./bin/bladedr-server >"$WORK/server.log" 2>&1 &
SERVER_PID=$!
wait_for 30 "server ready" curl -fsS "$B/readyz"
TOKEN=$(curl -fsS -X POST "$B/api/v1/login" -H 'content-type: application/json' \
  -d "$(jq -n --arg p "$ADMIN_PW" '{username:"admin",password:$p}')" | jq -r .token)

step "1. root scan of a host added without an architecture"
CRED=$(api POST /api/v1/credentials "$(jq -n --arg s "$(cat "$WORK/key")" --arg u "$SCAN_USER" \
  '{name:"live",username:$u,auth_type:"ssh_key",secret:$s}')" | jq -r .id)
HOST=$(api POST /api/v1/hosts "$(jq -n --arg c "$CRED" '{hostname:"live-host",primary_ip:"127.0.0.1",ssh_port:22,credential_id:$c}')" | jq -r .id)
SCAN=$(scan_and_wait "$HOST")
[ "$(jq -r .status <<<"$SCAN")" = ok ] || fail "scan is $(jq -r .status <<<"$SCAN"), want ok (root through passwordless sudo): $(jq -r .error <<<"$SCAN")"
HOST_JSON=$(api GET "/api/v1/hosts/$HOST")
[ "$(jq -r .arch <<<"$HOST_JSON")" = "$ARCH" ] || fail "recorded arch $(jq -r .arch <<<"$HOST_JSON"), want $ARCH"
echo "scan ok in $(jq -r .duration_ms <<<"$SCAN") ms on $(jq -r .os_name <<<"$HOST_JSON") $(jq -r .kernel <<<"$HOST_JSON"), arch $ARCH," \
  "$(api GET "/api/v1/observations?host=$HOST&limit=500" | jq length) findings"

step "2. sensor deploy with real Tetragon, to a host recorded with the wrong architecture"
WRONG=$([ "$ARCH" = amd64 ] && echo arm64 || echo amd64)
SHOST=$(api POST /api/v1/hosts "$(jq -n --arg c "$CRED" --arg a "$WRONG" \
  '{hostname:"live-sensor",primary_ip:"127.0.0.1",ssh_port:22,credential_id:$c,arch:$a}')" | jq -r .id)
api POST "/api/v1/hosts/$SHOST/sensor" '{"action":"enable"}' >/dev/null
[ "$(api GET "/api/v1/hosts/$SHOST" | jq -r .arch)" = "$ARCH" ] || fail "host arch not corrected from $WRONG to $ARCH"
[ "$(sudo cat /opt/bladedr/sensor | sha256sum)" = "$(sha256sum <"bin/bladedr-sensor.linux-$ARCH")" ] || fail "installed sensor is not the $ARCH build"
wait_for 30 "sensor service active" systemctl is-active --quiet bladedr-sensor
wait_for 180 "Tetragon writing events" sudo test -s /opt/bladedr/export/tetragon.log
cp /bin/true /tmp/bladedr-live-exec
sensor_finding() { # target -> succeeds once the server holds a sensor finding for it
  /tmp/bladedr-live-exec
  sudo cat /etc/shadow >/dev/null
  api GET "/api/v1/observations?host=$SHOST&source=ebpf_sensor&limit=500" |
    jq -e --arg t "$1" 'any(.[]; .evidence.target == $t)'
}
wait_for 120 "sensor finding for /tmp/bladedr-live-exec" sensor_finding /tmp/bladedr-live-exec
wait_for 60 "sensor finding for /etc/shadow" sensor_finding /etc/shadow
api GET "/api/v1/observations?host=$SHOST&source=ebpf_sensor&limit=500" |
  jq -r '.[] | "  \(.rule_id)  target=\(.evidence.target)  args=\(.evidence.policy_args | tostring)  count=\(.count)"'

step "3. response actions approved by a second admin"
api POST /api/v1/users '{"username":"approver","password":"approver-initial-1","role":"admin"}' >/dev/null
APPROVER=$(curl -fsS -X POST "$B/api/v1/login" -H 'content-type: application/json' \
  -d '{"username":"approver","password":"approver-initial-1"}' | jq -r .token)
curl -fsS -X POST "$B/api/v1/me/password" -H "Authorization: Bearer $APPROVER" -H 'content-type: application/json' \
  -d '{"current_password":"approver-initial-1","new_password":"approver-changed-2"}'
APPROVER=$(curl -fsS -X POST "$B/api/v1/login" -H 'content-type: application/json' \
  -d '{"username":"approver","password":"approver-changed-2"}' | jq -r .token)

run_response() { # playbook params-json -> waits for the action and prints it
  local id action
  id=$(api POST /api/v1/responses "$(jq -n --arg h "$SHOST" --arg p "$1" --argjson a "$2" '{host_id:$h,playbook:$p,params:$a,dry_run:false}')" | jq -r .id)
  curl -fsS -X POST "$B/api/v1/responses/$id/approve" -H "Authorization: Bearer $APPROVER" >/dev/null
  for _ in $(seq 60); do
    action=$(api GET "/api/v1/responses/$id")
    case $(jq -r .status <<<"$action") in
      succeeded) echo "$action"; return 0 ;;
      failed) fail "$1 failed: $(jq -r .error <<<"$action")" ;;
    esac
    sleep 1
  done
  fail "$1 did not finish"
}
sudo setsid sleep 600 </dev/null >/dev/null 2>&1 &
sleep 1
VICTIM_PID=$(pgrep -n -x sleep)
run_response kill_process "$(jq -n --arg p "$VICTIM_PID" --arg e "$(readlink -f "$(command -v sleep)")" '{pid:$p,expected_exe:$e}')" | jq -r '"  kill_process: \(.output)"'
wait_for 10 "process $VICTIM_PID gone" sh -c "! kill -0 $VICTIM_PID 2>/dev/null && ! sudo kill -0 $VICTIM_PID 2>/dev/null"
VICTIM_PID=""

printf '[Service]\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' |
  sudo tee /etc/systemd/system/bladedr-live-dummy.service >/dev/null
sudo systemctl daemon-reload && sudo systemctl enable --now bladedr-live-dummy >/dev/null 2>&1
run_response disable_systemd_unit '{"unit":"bladedr-live-dummy.service"}' | jq -r '"  disable_systemd_unit: \(.output | gsub("\n"; " "))"'
! systemctl is-active --quiet bladedr-live-dummy || fail "unit still active"
! systemctl is-enabled --quiet bladedr-live-dummy || fail "unit still enabled"

step "4. sensor disable"
api POST "/api/v1/hosts/$SHOST/sensor" '{"action":"disable"}' >/dev/null
[ -z "$(sudo docker ps -q -f name=bladedr-tetragon)" ] || fail "Tetragon still running"
! systemctl is-active --quiet bladedr-sensor || fail "sensor still running"
[ "$(api GET "/api/v1/hosts/$SHOST" | jq -r .mode)" = scan_only ] || fail "host not back to scan_only"
echo "Tetragon and the sensor are gone; host is scan_only"

step "5. fleet of $FLEET sshd containers scanned on a schedule under full CPU load"
cp scripts/live/fleet/Dockerfile "$WORK/"
cp "$WORK/key.pub" "$WORK/authorized_keys"
docker build -q -t bladedr-live-target "$WORK" >/dev/null
ROOTCRED=$(api POST /api/v1/credentials "$(jq -n --arg s "$(cat "$WORK/key")" '{name:"fleet",username:"root",auth_type:"ssh_key",secret:$s}')" | jq -r .id)
COLL=$(api POST /api/v1/collections '{"name":"live-fleet","dynamic":true,"match_tags":{"fleet":"live"}}' | jq -r .id)
for i in $(seq "$FLEET"); do
  docker run -d --label bladedr-live --name "bladedr-live-$i" -p "127.0.0.1::22" bladedr-live-target >/dev/null
  port=$(docker port "bladedr-live-$i" 22/tcp | head -1 | sed 's/.*://')
  api POST /api/v1/hosts "$(jq -n --arg c "$ROOTCRED" --argjson p "$port" --arg n "fleet-$i" \
    '{hostname:$n,primary_ip:"127.0.0.1",ssh_port:$p,credential_id:$c,tags:{fleet:"live"}}')" >/dev/null
done
for _ in $(seq "$(nproc)"); do (while :; do :; done) & LOAD_PIDS="$LOAD_PIDS $!"; done
START=$(date +%s)
api POST /api/v1/schedules "$(jq -n --arg c "$COLL" '{name:"fleet",collection_id:$c,interval_s:3600,enabled:true}')" >/dev/null
fleet_done() {
  api GET /api/v1/hosts | jq -e '[.[] | select(.tags.fleet == "live")] | length > 0 and all(.status == "online" or .status == "unreachable")'
}
wait_for 600 "every fleet host scanned" fleet_done
ELAPSED=$(( $(date +%s) - START ))
kill $LOAD_PIDS 2>/dev/null; LOAD_PIDS=""
api GET /api/v1/hosts | jq -r '[.[] | select(.tags.fleet == "live")] | group_by(.status) | map("\(.[0].status)=\(length)") | join(" ")'
DOWN=$(api GET /api/v1/hosts | jq '[.[] | select(.tags.fleet == "live" and .status != "online")] | length')
[ "$DOWN" = 0 ] || fail "$DOWN fleet hosts were not scanned"
api GET "/api/v1/scan-jobs?limit=500" | jq -r --argjson n "$FLEET" '
  [.[] | select(.trigger == "scheduled")] as $j
  | "\($j | length) scheduled jobs, \([$j[] | select(.status == "succeeded")] | length) succeeded, attempts max \([$j[].attempts] | max)"'
echo "fleet of $FLEET scanned in ${ELAPSED}s with $(nproc) CPUs busy"

step "PASS: live host checks on $ARCH ($(uname -r))"
