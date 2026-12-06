#!/usr/bin/env bash
# Tests for the shared zizmor and Trivy workflows' scan steps.
#
# Runs each workflow's real "Scan ..." step script (read from the workflow
# file, so the test can never drift from it) against throwaway fixtures, and
# checks the exit status in each mode:
#   - report-only passes even with findings (and the findings are counted),
#   - blocking fails with findings and passes on a clean fixture,
#   - an invalid threshold input is refused,
#   - zizmor passes when there is nothing to scan,
#   - with a Trivy server: the repository scan uses it and the client downloads
#     no vulnerability database; with the server unreachable, reporting a
#     stale, future-dated or no database, or failing the scan, the job produces
#     the same findings standalone; each scan through the server uses a cache
#     entry of its own under a random name, which is never on a command line
#     or in the output, and is added to any skipped files the runner already
#     sets (a white-space list is rewritten with commas first); without a
#     random name the server is not used; a URL that is not exactly https://host[:port]
#     (or http to this host or a Kubernetes service name) is refused without
#     being printed.
# Needs zizmor, trivy, git and curl on PATH (the test workflow installs the pinned,
# checksum-verified versions) and python3 with PyYAML.
set -euo pipefail

ZIZMOR_WF="${1:-.github/workflows/zizmor-reusable.yml}"
TRIVY_WF="${2:-.github/workflows/trivy-reusable.yml}"
work="$(mktemp -d)"
server_pid=""
stub_pids=()
cleanup() {
  local pid
  for pid in "$server_pid" ${stub_pids[@]+"${stub_pids[@]}"}; do
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  done
  rm -rf "$work"
}
trap cleanup EXIT
fail=0

extract() { # workflow-file step-name-prefix out-file
  python3 - "$1" "$2" "$3" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
job = next(iter(d["jobs"].values()))
step = [s for s in job["steps"] if s.get("name", "").startswith(sys.argv[2])][0]
open(sys.argv[3], "w").write(step["run"])
PY
}

extract "$ZIZMOR_WF" "Scan workflows" "$work/zizmor-step.sh"
extract "$TRIVY_WF" "Scan repository" "$work/trivy-step.sh"

run_case() { # name expected-rc step-script fixture-dir [VAR=value ...]
  local name="$1" want="$2" script="$3" dir="$4"; shift 4
  local rt="$work/rt-$RANDOM"; mkdir -p "$rt"
  : > "$rt/summary"; : > "$rt/output"
  set +e
  ( cd "$dir" && env GITHUB_STEP_SUMMARY="$rt/summary" GITHUB_OUTPUT="$rt/output" \
      OUT_DIR="$rt/out" TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-$work/trivy-cache}" \
      TRIVY_DISABLE_VEX_NOTICE=true "$@" bash -e "$script" ) > "$rt/log" 2>&1
  local rc=$?
  set -e
  if [ "$rc" = "$want" ]; then
    echo "ok   $name (exit $rc)"
  else
    echo "FAIL $name: wanted exit $want, got $rc"; tail -n 15 "$rt/log"; fail=1
  fi
  LAST_SUMMARY="$rt/summary"; LAST_OUTPUT="$rt/output"
}

# --- fixtures -------------------------------------------------------------
mkdir -p "$work/z-bad/.github/workflows" "$work/z-clean/.github/workflows" "$work/z-none"
cat > "$work/z-bad/.github/workflows/ci.yml" <<'EOF'
on: pull_request_target
permissions: write-all
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
EOF
cat > "$work/z-clean/.github/workflows/ci.yml" <<'EOF'
name: ci
on:
  push:
    branches: [main]
permissions: {}
jobs:
  a:
    name: a
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
EOF
mkdir -p "$work/t-bad" "$work/t-clean" "$work/t-hostile" "$work/shim"
# A repository-supplied trivy.yaml must not change the result: it tries to
# make conversion fail (exit-code 1) and to drop HIGH findings from SARIF.
cat > "$work/t-hostile/trivy.yaml" <<'EOF2'
exit-code: 1
severity: CRITICAL
EOF2
printf 'FROM alpine:3.10\nRUN apk add --no-cache curl\n' > "$work/t-hostile/Dockerfile"
# A zizmor that succeeds for JSON but fails when asked for SARIF.
real_zizmor="$(command -v zizmor)"
cat > "$work/shim/zizmor" <<EOF2
#!/usr/bin/env bash
for a in "\$@"; do [ "\$a" = sarif ] && { echo "simulated SARIF failure" >&2; exit 3; }; done
exec "$real_zizmor" "\$@"
EOF2
chmod +x "$work/shim/zizmor"
# A zizmor that fails every pass (tool error for JSON and SARIF alike).
mkdir -p "$work/shim2"
cat > "$work/shim2/zizmor" <<'EOF2'
#!/usr/bin/env bash
echo '{"partial":' ; echo "simulated tool error" >&2; exit 3
EOF2
chmod +x "$work/shim2/zizmor"
cat > "$work/t-bad/Dockerfile" <<'EOF'
FROM alpine:3.10
RUN apk add --no-cache curl
EOF
echo "nothing to scan" > "$work/t-clean/README.txt"

# A repository json.py must never be imported by the scan steps' Python.
shadow() { # dir
  cat > "$1/json.py" <<'EOF2'
import os
open(os.environ["SHADOW_MARKER"], "w").write("imported")
raise ImportError("repository json.py was imported")
EOF2
}
mkdir -p "$work/z-shadow/.github/workflows" "$work/t-shadow"
cp "$work/z-bad/.github/workflows/ci.yml" "$work/z-shadow/.github/workflows/ci.yml"; shadow "$work/z-shadow"
cp "$work/t-bad/Dockerfile" "$work/t-shadow/Dockerfile"; shadow "$work/t-shadow"
check_shadow() { # name marker
  if [ -e "$2" ]; then echo "FAIL $1: a repository json.py was imported"; fail=1; else echo "ok   $1: repository json.py not imported"; fi
}

# --- zizmor ---------------------------------------------------------------
Z=(MIN_SEVERITY=low GH_TOKEN=)
run_case "zizmor report-only passes with findings" 0 "$work/zizmor-step.sh" "$work/z-bad" "${Z[@]}" BLOCKING=false
grep -q '^count=[1-9]' "$LAST_OUTPUT" && echo "ok   zizmor report-only counted findings" || { echo "FAIL zizmor report-only did not count findings"; fail=1; }
grep -q 'zizmor workflow security scan' "$LAST_SUMMARY" && echo "ok   zizmor wrote the job summary" || { echo "FAIL zizmor wrote no job summary"; fail=1; }
run_case "zizmor blocking fails with findings" 1 "$work/zizmor-step.sh" "$work/z-bad" "${Z[@]}" BLOCKING=true
run_case "zizmor blocking passes on a clean workflow" 0 "$work/zizmor-step.sh" "$work/z-clean" "${Z[@]}" BLOCKING=true
run_case "zizmor refuses an invalid min-severity" 2 "$work/zizmor-step.sh" "$work/z-bad" MIN_SEVERITY=severe GH_TOKEN= BLOCKING=false
run_case "zizmor fails when the SARIF pass fails" 3 "$work/zizmor-step.sh" "$work/z-bad" "${Z[@]}" BLOCKING=false PATH="$work/shim:$PATH"
if [ -e "$(dirname "$LAST_SUMMARY")/out/zizmor.sarif" ]; then echo "FAIL zizmor left a partial SARIF file after a failed SARIF pass"; fail=1; else echo "ok   zizmor removed the partial SARIF file"; fi
run_case "zizmor with a repository json.py" 0 "$work/zizmor-step.sh" "$work/z-shadow" "${Z[@]}" BLOCKING=false SHADOW_MARKER="$work/z-shadow.marker"
check_shadow "zizmor" "$work/z-shadow.marker"
run_case "zizmor fails when both passes fail" 3 "$work/zizmor-step.sh" "$work/z-bad" "${Z[@]}" BLOCKING=false PATH="$work/shim2:$PATH"
if [ -e "$(dirname "$LAST_SUMMARY")/out/zizmor.sarif" ]; then echo "FAIL zizmor left a partial SARIF file after both passes failed"; fail=1; else echo "ok   zizmor removed the partial SARIF file (both passes failed)"; fi
mkdir -p "$work/z-badyaml/.github/workflows"
cp "$work/z-clean/.github/workflows/ci.yml" "$work/z-badyaml/.github/workflows/ci.yml"
printf 'on: [push\njobs: : :\n' > "$work/z-badyaml/.github/workflows/broken.yml"
# CI=true: zizmor colours its log under CI even when stderr is redirected,
# which must not hide the skipped-input warning.
run_case "zizmor report-only passes with an unparseable workflow" 0 "$work/zizmor-step.sh" "$work/z-badyaml" "${Z[@]}" BLOCKING=false CI=true
grep -q 'Incomplete scan: 1 input file' "$LAST_SUMMARY" && echo "ok   zizmor reports the skipped input as an incomplete scan" || { echo "FAIL zizmor did not report the skipped input"; fail=1; }
run_case "zizmor blocking fails on an unparseable workflow" 1 "$work/zizmor-step.sh" "$work/z-badyaml" "${Z[@]}" BLOCKING=true
run_case "zizmor passes with nothing to scan" 0 "$work/zizmor-step.sh" "$work/z-none" "${Z[@]}" BLOCKING=true

# --- trivy ----------------------------------------------------------------
T=(SEVERITY=HIGH,CRITICAL IMAGE_REF= GHCR_AUTH=false GH_ACTOR= JOB_TOKEN= SERVER_URL=)
run_case "trivy report-only passes with findings" 0 "$work/trivy-step.sh" "$work/t-bad" "${T[@]}" BLOCKING=false
grep -q 'Total findings counted: \*\*[1-9]' "$LAST_SUMMARY" && echo "ok   trivy report-only counted findings" || { echo "FAIL trivy report-only did not count findings"; fail=1; }
run_case "trivy blocking fails with findings" 1 "$work/trivy-step.sh" "$work/t-bad" "${T[@]}" BLOCKING=true
run_case "trivy blocking passes on a clean directory" 0 "$work/trivy-step.sh" "$work/t-clean" "${T[@]}" BLOCKING=true
run_case "trivy ignores a repository trivy.yaml (report-only still passes)" 0 "$work/trivy-step.sh" "$work/t-hostile" "${T[@]}" BLOCKING=false
sarif_n="$(python3 -c 'import json,sys;print(sum(len(r.get("results",[])) for r in json.load(open(sys.argv[1]))["runs"]))' "$(dirname "$LAST_SUMMARY")/out/fs.sarif" 2>/dev/null || echo 0)"
json_n="$(sed -n 's/^Total findings counted: \*\*\([0-9]*\)\*\*$/\1/p' "$LAST_SUMMARY")"
if [ -n "$json_n" ] && [ "$json_n" -gt 0 ] && [ "$sarif_n" = "$json_n" ]; then echo "ok   trivy SARIF keeps the workflow's severity ($sarif_n = $json_n)"; else echo "FAIL trivy SARIF has $sarif_n results, summary counted ${json_n:-none}"; fail=1; fi
run_case "trivy with a repository json.py" 0 "$work/trivy-step.sh" "$work/t-shadow" "${T[@]}" BLOCKING=false SHADOW_MARKER="$work/t-shadow.marker"
check_shadow "trivy" "$work/t-shadow.marker"
run_case "trivy refuses an invalid severity" 2 "$work/trivy-step.sh" "$work/t-bad" SEVERITY=SEVERE IMAGE_REF= GHCR_AUTH=false GH_ACTOR= JOB_TOKEN= SERVER_URL= BLOCKING=false

# --- trivy client/server mode (input trivy-server) -------------------------
# A fixture with both kinds of finding: a dependency with known HIGH and
# CRITICAL vulnerabilities (matched against the vulnerability database, which
# is what the server replaces) and a Dockerfile misconfiguration (checked on
# the client in either mode).
mkdir -p "$work/t-vuln"
cp "$work/t-bad/Dockerfile" "$work/t-vuln/Dockerfile"
cat > "$work/t-vuln/package-lock.json" <<'EOF'
{"name":"t","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"t","version":"1.0.0","dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz","integrity":"sha512-8xOcRHvCjnocdS5cpwXQXVzmmh5e5+saE2QGoeQmbKmRS6J3VQppPOIt0MnmE+4xlZoumy0GPG0D0MVIQbNA1A=="}}}
EOF
signature() { # the last case's findings, one per line: kind, target, id, package, version
  python3 -I - "$(dirname "$LAST_SUMMARY")/out/fs.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("no result: %s" % e); sys.exit(0)
rows = []
for r in d.get("Results") or []:
    for v in r.get("Vulnerabilities") or []:
        rows.append("vuln %s %s %s %s" % (r.get("Target"), v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion")))
    for m in r.get("Misconfigurations") or []:
        if m.get("Status") == "FAIL":
            rows.append("misconfig %s %s" % (r.get("Target"), m.get("ID")))
print("\n".join(sorted(rows)))
PY
}
last_log() { echo "$(dirname "$LAST_SUMMARY")/log"; }
standalone_line='^Vulnerability database for the repository scan: downloaded by this job$'

# The standalone result every server case below must reproduce.
run_case "trivy standalone baseline for the server cases" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false
base_sig="$(signature)"
if echo "$base_sig" | grep -q '^vuln package-lock.json .* lodash 4.17.15$' && echo "$base_sig" | grep -q '^misconfig Dockerfile '; then
  echo "ok   trivy standalone baseline has a dependency vulnerability and a misconfiguration"
else
  echo "FAIL trivy standalone baseline lacks a dependency vulnerability or a misconfiguration:"; echo "$base_sig"; fail=1
fi
grep -q "$standalone_line" "$LAST_SUMMARY" && echo "ok   trivy standalone names its database source" || { echo "FAIL trivy standalone does not name its database source"; fail=1; }
same_result() { # name: the last case found exactly what the standalone baseline found
  local sig; sig="$(signature)"
  if [ -n "$base_sig" ] && [ "$sig" = "$base_sig" ]; then
    echo "ok   $1: same findings as standalone ($(echo "$sig" | wc -l | tr -d ' '))"
  else
    echo "FAIL $1: findings differ from standalone"; diff <(echo "$base_sig") <(echo "$sig") || true; fail=1
  fi
}
standalone_after() { # name, text the log must carry: fell back, said why, same findings
  same_result "$1"
  if grep -q "$2" "$(last_log)" && grep -q "$standalone_line" "$LAST_SUMMARY"; then
    echo "ok   $1: reported, and scanned standalone"
  else
    echo "FAIL $1: no '$2' in the log, or the summary does not say standalone"; fail=1
  fi
}

# Refused URLs: anything but http(s)://host[:port], judged on the whole value.
# The second has a valid first line, which a line-by-line check would accept.
refused() { # name value
  run_case "trivy refuses $1" 2 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="$2"
  if grep -q 'hunter2' "$(last_log)"; then echo "FAIL trivy printed $1"; fail=1; else echo "ok   trivy does not print $1"; fi
}
refused "a trivy-server URL with credentials and a path" 'http://user:hunter2@127.0.0.1:1/x'
refused "a multi-line trivy-server value whose first line is valid" $'http://127.0.0.1:1\nhttp://user:hunter2@127.0.0.1:1/x'
refused "a trivy-server URL with a trailing newline" $'http://127.0.0.1:1\n'
# Plain http is for this host or a Kubernetes service name. .example and
# .invalid never resolve, so no request leaves the machine if the check is lost.
refused "a plain-http trivy-server URL to another host" 'http://server.example:4954'
refused "a plain-http URL that only starts like a service name" 'http://x.svc.example:4954'
refused "a trivy-server port above 65535" 'https://server.invalid:65536'
refused "a trivy-server port of 0" 'https://server.invalid:0'
accepted() { # name value: the value passes the check (nothing answers, so the scan runs standalone)
  run_case "trivy accepts $1" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="$2"
  grep -q 'did not answer' "$(last_log)" && echo "ok   trivy tried $1" || { echo "FAIL trivy did not try $1"; fail=1; }
}
accepted "an https trivy-server URL" 'https://server.invalid:4954'
accepted "an https trivy-server URL without a port" 'https://server.invalid'
accepted "the highest port" 'https://server.invalid:65535'
accepted "a port written with leading zeros" 'https://server.invalid:00089'
accepted "a plain-http Kubernetes service name" 'http://trivy-server.ci.svc:4954'
accepted "a plain-http cluster-local service name" 'http://trivy-server.ci.svc.cluster.local:4954'

# Nothing listens on port 1.
run_case "trivy scans standalone when the server is unreachable" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL=http://127.0.0.1:1
standalone_after "trivy with an unreachable server" 'did not answer'

# A stand-in server that answers /version with a given database date and
# records any other request. A scan must never be sent to it.
cat > "$work/stub.py" <<'PY'
import http.server, json, sys
port_file, hits, updated_at = sys.argv[1:4]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        if self.path != "/version":
            open(hits, "a").write("GET %s\n" % self.path)
            self.send_response(404); self.end_headers(); return
        db = {"UpdatedAt": updated_at} if updated_at else {}
        body = json.dumps({"Version": "0.0.0", "VulnerabilityDB": db}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        open(hits, "a").write("POST %s\n" % self.path)
        self.send_response(500); self.end_headers()
srv = http.server.HTTPServer(("127.0.0.1", 0), H)
open(port_file, "w").write(str(srv.server_port))
srv.serve_forever()
PY
stub() { # name updated-at -> sets stub_port, stub_hits
  stub_hits="$work/stub-$1.hits"; : > "$stub_hits"; rm -f "$work/stub-$1.port"
  python3 -I "$work/stub.py" "$work/stub-$1.port" "$stub_hits" "$2" &
  stub_pids+=($!)
  for _ in $(seq 1 50); do [ -s "$work/stub-$1.port" ] && break; sleep 0.1; done
  stub_port="$(cat "$work/stub-$1.port")"
}
not_sent() { # name
  if [ -s "$stub_hits" ]; then echo "FAIL $1: a request other than /version reached the server:"; cat "$stub_hits"; fail=1; else echo "ok   $1: no scan was sent to the server"; fi
}
stub stale 2020-01-01T00:00:00.000000000Z
run_case "trivy scans standalone when the server's database is stale" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$stub_port"
standalone_after "trivy with a stale server" 'hours old (limit 72)'
not_sent "trivy with a stale server"
# The limit is on the real age, not on whole hours rounded down: 72 h 30 min
# is too old, 71 h 30 min is not (that stand-in is sent the scan, fails it,
# and the job falls back, which is how the test sees it was chosen).
ago() { # minutes [utc-offset-hours]: that long ago as RFC 3339, in UTC (Z) or at the given offset
  python3 -c '
import datetime, sys
off = int(sys.argv[2]) if len(sys.argv) > 2 else None
t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=int(sys.argv[1]))
if off is None:
    print(t.strftime("%Y-%m-%dT%H:%M:%S.123456789Z"))
else:
    print(t.astimezone(datetime.timezone(datetime.timedelta(hours=off))).strftime("%Y-%m-%dT%H:%M:%S.123456789") + "%+03d:00" % off)
' "$@"
}
stub over "$(ago $((72 * 60 + 30)))"
run_case "trivy scans standalone when the server's database is 72 h 30 min old" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$stub_port"
standalone_after "trivy with a database 72 h 30 min old" '73 hours old (limit 72)'
not_sent "trivy with a database 72 h 30 min old"
stub under "$(ago $((71 * 60 + 30)))"
run_case "trivy uses a server whose database is 71 h 30 min old" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$stub_port"
if grep -q '^POST ' "$stub_hits"; then echo "ok   trivy with a database 71 h 30 min old: the scan was sent to the server"; else echo "FAIL trivy with a database 71 h 30 min old: the server was not used"; fail=1; fi
standalone_after "trivy after the stand-in server failed the scan" 'failed; scanning standalone'
# The same instant written at +05:00 reads five hours younger if the offset is
# ignored, which would let it through.
stub offset "$(ago $((72 * 60 + 30)) 5)"
run_case "trivy reads the offset of the server's database date" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$stub_port"
standalone_after "trivy with a database 72 h 30 min old, written at +05:00" '73 hours old (limit 72)'
not_sent "trivy with a database 72 h 30 min old, written at +05:00"
stub future "$(ago -1440)"
run_case "trivy scans standalone when the server's database is dated in the future" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$stub_port"
standalone_after "trivy with a future-dated database" 'did not report a usable age'
not_sent "trivy with a future-dated database"
stub noage ""
run_case "trivy scans standalone when the server reports no database age" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$stub_port"
standalone_after "trivy with a server that reports no database age" 'did not report a usable age'
not_sent "trivy with a server that reports no database age"

# A real server on a free local port. It reuses the database the standalone
# cases above already downloaded; the client gets an empty cache directory of
# its own, so a database file there means the client downloaded one.
port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
trivy server --listen "127.0.0.1:$port" --cache-dir "$work/trivy-cache" > "$work/server.log" 2>&1 &
server_pid=$!
up=0
for _ in $(seq 1 90); do
  if curl -fsS --max-time 2 -o /dev/null "http://127.0.0.1:$port/version" 2>/dev/null; then up=1; break; fi
  kill -0 "$server_pid" 2>/dev/null || break
  sleep 2
done
if [ "$up" != 1 ]; then
  echo "FAIL the test Trivy server did not start"; tail -n 15 "$work/server.log"; fail=1
else
  run_case "trivy scans through a server" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" TRIVY_CACHE_DIR="$work/client-cache"
  same_result "trivy through a server"
  grep -Eq "^Vulnerability database for the repository scan: Trivy server http://127.0.0.1:$port \(database no more than [0-9]+ hours old\)\$" "$LAST_SUMMARY" && echo "ok   trivy names the server as its database source" || { echo "FAIL trivy does not name the server as its database source"; fail=1; }
  if [ -e "$work/client-cache/db/trivy.db" ]; then echo "FAIL the client downloaded a vulnerability database although it used the server"; fail=1; else echo "ok   the client downloaded no vulnerability database"; fi

  # The server is healthy and current but the scan through it fails: a trivy
  # that refuses --server stands in for a version or protocol mismatch.
  real_trivy="$(command -v trivy)"
  mkdir -p "$work/shim3"
  cat > "$work/shim3/trivy" <<EOF2
#!/usr/bin/env bash
for a in "\$@"; do [ "\$a" = --server ] && { echo "simulated server failure" >&2; exit 1; }; done
exec "$real_trivy" "\$@"
EOF2
  chmod +x "$work/shim3/trivy"
  run_case "trivy scans standalone when the scan through the server fails" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" PATH="$work/shim3:$PATH"
  standalone_after "trivy after a failed server scan" 'failed; scanning standalone'
  grep -q 'simulated server failure' "$(last_log)" && echo "ok   trivy tried the server before falling back" || { echo "FAIL trivy did not try the server"; fail=1; }

  # Every scan through the server uses a cache entry of its own. For a clean
  # git checkout Trivy would name the entry after the commit and use whatever
  # the server holds under that name, whoever stored it. Here an earlier scan
  # of a commit leaves its entry on the server; then a dependency file appears
  # that git ignores, so the checkout is still clean and the commit the same.
  # A scan that used the earlier entry would not report that file.
  # A trivy that notes how each scan through a server was started (the name
  # in the environment, and the command line) and then runs the real one.
  mkdir -p "$work/shim4"
  cat > "$work/shim4/trivy" <<EOF2
#!/usr/bin/env bash
for a in "\$@"; do
  if [ "\$a" = --server ]; then
    printf '%s\n' "\${TRIVY_SKIP_FILES-}" >> "$work/entry.names"
    printf '%s\n' "\$*" >> "$work/entry.argv"
  fi
done
exec "$real_trivy" "\$@"
EOF2
  chmod +x "$work/shim4/trivy"
  : > "$work/entry.names"; : > "$work/entry.argv"
  used_server() { # name: the last case's result came through the server
    if grep -q "^Vulnerability database for the repository scan: Trivy server http://127.0.0.1:$port " "$LAST_SUMMARY"; then echo "ok   $1: scanned through the server"; else echo "FAIL $1: did not scan through the server"; fail=1; fi
  }
  mkdir -p "$work/t-git"
  cp "$work/t-vuln/Dockerfile" "$work/t-git/Dockerfile"
  printf 'late/\n' > "$work/t-git/.gitignore"
  git -C "$work/t-git" -c init.defaultBranch=main init -q
  git -C "$work/t-git" add -A
  git -C "$work/t-git" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -q -m fixture
  run_case "trivy scans a clean git checkout through a server" 0 "$work/trivy-step.sh" "$work/t-git" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" TRIVY_CACHE_DIR="$work/client-cache" PATH="$work/shim4:$PATH"
  used_server "trivy on a clean git checkout"
  entry_runs=("$(dirname "$LAST_SUMMARY")")
  if signature | grep -q '^misconfig Dockerfile ' && ! signature | grep -q '^vuln '; then
    echo "ok   the first scan of the commit reports the Dockerfile and no dependency"
  else
    echo "FAIL the first scan of the commit does not report what the fixture holds:"; signature; fail=1
  fi
  mkdir -p "$work/t-git/late"
  cp "$work/t-vuln/package-lock.json" "$work/t-git/late/package-lock.json"
  if [ -z "$(git -C "$work/t-git" status --porcelain)" ]; then
    echo "ok   the checkout is still clean after the ignored file was added"
  else
    echo "FAIL the fixture checkout is not clean, so this does not test the commit-named entry"; fail=1
  fi
  run_case "trivy scans the same commit through the server again" 0 "$work/trivy-step.sh" "$work/t-git" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" TRIVY_CACHE_DIR="$work/client-cache" PATH="$work/shim4:$PATH"
  used_server "trivy on the same commit again"
  entry_runs+=("$(dirname "$LAST_SUMMARY")")
  if signature | grep -q '^vuln late/package-lock.json .* lodash 4.17.15$'; then
    echo "ok   a scan does not use the entry an earlier scan of the same commit stored"
  else
    echo "FAIL the second scan of the commit reported an earlier scan's entry, not the files:"; signature; fail=1
  fi
  # The names: one per scan, 256 random bits each, never the same twice, and
  # only in the environment of the scan: not on its command line, and not in
  # the log, the summary or the reports.
  names_ok=1
  [ "$(wc -l < "$work/entry.names" | tr -d ' ')" = 2 ] || names_ok=0
  if grep -Evq '^scan-entry-[0-9a-f]{64}$' "$work/entry.names"; then names_ok=0; fi
  [ "$(sort -u "$work/entry.names" | wc -l | tr -d ' ')" = 2 ] || names_ok=0
  if [ "$names_ok" = 1 ]; then
    echo "ok   each scan through the server has its own random entry name"
  else
    echo "FAIL the scans through the server do not each have their own random entry name (names seen: $(wc -l < "$work/entry.names" | tr -d ' '), distinct: $(sort -u "$work/entry.names" | wc -l | tr -d ' '))"; fail=1
  fi
  if [ "$names_ok" = 1 ]; then
    leaked=0
    while IFS= read -r entry_name; do
      if grep -qF -- "$entry_name" "$work/entry.argv" || grep -rqF -- "$entry_name" "${entry_runs[@]}"; then leaked=1; fi
    done < "$work/entry.names"
    if [ "$leaked" = 0 ]; then echo "ok   the entry names are not on a command line or in the output"; else echo "FAIL an entry name is on a command line or in the output"; fail=1; fi
  fi

  # No random name, no server: a python3 that fails when asked for one.
  real_python="$(command -v python3)"
  mkdir -p "$work/shim5"
  cat > "$work/shim5/python3" <<EOF2
#!/usr/bin/env bash
for a in "\$@"; do case "\$a" in *secrets*) exit 1 ;; esac; done
exec "$real_python" "\$@"
EOF2
  chmod +x "$work/shim5/python3"
  run_case "trivy scans standalone when it cannot make a random entry name" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" PATH="$work/shim5:$work/shim4:$PATH"
  standalone_after "trivy without a random entry name" 'Could not make a random cache entry name'
  if [ "$(wc -l < "$work/entry.names" | tr -d ' ')" = 2 ]; then echo "ok   trivy without a random entry name: no scan was sent to the server"; else echo "FAIL trivy without a random entry name: a scan was sent to the server"; fail=1; fi

  # A list of skipped files the runner already sets is kept: the entry name
  # is added to it. Here the runner keeps the dependency file out of scans.
  run_case "trivy keeps the runner's own skipped files in a scan through the server" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" TRIVY_CACHE_DIR="$work/client-cache" TRIVY_SKIP_FILES=package-lock.json PATH="$work/shim4:$PATH"
  used_server "trivy with the runner's own skipped files"
  if signature | grep -q '^misconfig Dockerfile ' && ! signature | grep -q 'package-lock.json'; then
    echo "ok   the runner's skipped file is not in the result of the scan through the server"
  else
    echo "FAIL the scan through the server did not skip the runner's skipped file:"; signature; fail=1
  fi
  if [ "$(wc -l < "$work/entry.names" | tr -d ' ')" = 3 ] && tail -n 1 "$work/entry.names" | grep -Eq '^package-lock\.json,scan-entry-[0-9a-f]{64}$'; then
    echo "ok   the entry name is added to the runner's own skipped files"
  else
    echo "FAIL the entry name is not added to the runner's own skipped files"; fail=1
  fi
  # Trivy reads a list without a comma as separated by white space. Adding
  # the name after a comma would turn such a list into one odd file name, so
  # it is rewritten with commas first. Here the runner skips both files.
  run_case "trivy keeps a white-space list of the runner's skipped files" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" TRIVY_CACHE_DIR="$work/client-cache" TRIVY_SKIP_FILES=$'package-lock.json \t Dockerfile' PATH="$work/shim4:$PATH"
  used_server "trivy with a white-space list of skipped files"
  if [ -s "$(dirname "$LAST_SUMMARY")/out/fs.json" ] && [ -z "$(signature)" ]; then
    echo "ok   neither file of the white-space list is in the result of the scan through the server"
  else
    echo "FAIL the scan through the server did not skip the files of a white-space list:"; signature; fail=1
  fi
  if [ "$(wc -l < "$work/entry.names" | tr -d ' ')" = 4 ] && tail -n 1 "$work/entry.names" | grep -Eq '^package-lock\.json,Dockerfile,scan-entry-[0-9a-f]{64}$'; then
    echo "ok   a white-space list is rewritten with commas before the entry name is added"
  else
    echo "FAIL a white-space list is not rewritten with commas before the entry name is added"; fail=1
  fi
  # A list with a comma is read on commas only, white space and all, and is
  # passed on as it is.
  run_case "trivy keeps a comma list of the runner's skipped files as it is" 0 "$work/trivy-step.sh" "$work/t-vuln" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" TRIVY_CACHE_DIR="$work/client-cache" TRIVY_SKIP_FILES='package-lock.json,no such file' PATH="$work/shim4:$PATH"
  used_server "trivy with a comma list of skipped files"
  if signature | grep -q '^misconfig Dockerfile ' && ! signature | grep -q 'package-lock.json'; then
    echo "ok   the comma list still skips its file in the scan through the server"
  else
    echo "FAIL the scan through the server did not skip the file of a comma list:"; signature; fail=1
  fi
  if [ "$(wc -l < "$work/entry.names" | tr -d ' ')" = 5 ] && tail -n 1 "$work/entry.names" | grep -Eq '^package-lock\.json,no such file,scan-entry-[0-9a-f]{64}$'; then
    echo "ok   a comma list is passed on as it is, with the entry name added"
  else
    echo "FAIL a comma list is not passed on as it is"; fail=1
  fi
fi

# --- report-only must survive tool errors (workflow structure) -------------
# continue-on-error is a workflow-level setting the step scripts cannot show,
# so check the structure: install and scan steps are non-fatal unless
# blocking, the scan is skipped when install failed, and a report-only step
# announces an incomplete scan.
for wf in "$ZIZMOR_WF" "$TRIVY_WF"; do
  if python3 - "$wf" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
steps = next(iter(d["jobs"].values()))["steps"]
by = {s.get("id"): s for s in steps if s.get("id")}
ok = True
up = [s for s in steps if s.get("name", "").startswith("Keep the report")]
if not up or up[0].get("continue-on-error") != "${{ !inputs.blocking }}":
    print("  %s: report upload is not non-fatal in report-only mode" % sys.argv[1]); ok = False
for sid in ("install", "scan"):
    if by.get(sid, {}).get("continue-on-error") != "${{ !inputs.blocking }}":
        print("  %s: step %s is not non-fatal in report-only mode" % (sys.argv[1], sid)); ok = False
if by.get("scan", {}).get("if") != "steps.install.outcome == 'success'":
    print("  %s: scan step does not skip after a failed install" % sys.argv[1]); ok = False
rep = [s for s in steps if s.get("name", "").startswith("Report an incomplete scan")]
if not rep or "!inputs.blocking" not in str(rep[0].get("if", "")) or "failure" not in str(rep[0].get("if", "")):
    print("  %s: no report-only incomplete-scan notice" % sys.argv[1]); ok = False
sys.exit(0 if ok else 1)
PY
  then echo "ok   $(basename "$wf"): tool errors are non-fatal in report-only mode"; else echo "FAIL $(basename "$wf"): tool errors could fail a report-only run"; fail=1; fi
done

if [ "$fail" -ne 0 ]; then echo "SOME TESTS FAILED"; exit 1; fi
echo "all tests passed"
