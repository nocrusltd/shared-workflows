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
#     no vulnerability database; with the server unreachable, or failing the
#     scan, the job still produces the same result standalone.
# Needs zizmor, trivy and curl on PATH (the test workflow installs the pinned,
# checksum-verified versions) and python3 with PyYAML.
set -euo pipefail

ZIZMOR_WF="${1:-.github/workflows/zizmor-reusable.yml}"
TRIVY_WF="${2:-.github/workflows/trivy-reusable.yml}"
work="$(mktemp -d)"
server_pid=""
cleanup() {
  if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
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
# The standalone result every server case below must reproduce.
run_case "trivy standalone baseline for the server cases" 0 "$work/trivy-step.sh" "$work/t-bad" "${T[@]}" BLOCKING=false
base_n="$(sed -n 's/^Total findings counted: \*\*\([0-9]*\)\*\*$/\1/p' "$LAST_SUMMARY")"
grep -q '^Vulnerability database for the repository scan: downloaded by this job$' "$LAST_SUMMARY" && echo "ok   trivy standalone names its database source" || { echo "FAIL trivy standalone does not name its database source"; fail=1; }
same_result() { # name: the last case counted what the standalone baseline counted
  local n; n="$(sed -n 's/^Total findings counted: \*\*\([0-9]*\)\*\*$/\1/p' "$LAST_SUMMARY")"
  if [ -n "$base_n" ] && [ "$base_n" -gt 0 ] && [ "$n" = "$base_n" ]; then echo "ok   $1: same findings as standalone ($n)"; else echo "FAIL $1: counted '$n', standalone counted '$base_n'"; fail=1; fi
}
last_log() { echo "$(dirname "$LAST_SUMMARY")/log"; }

run_case "trivy refuses a trivy-server URL with a path or credentials" 2 "$work/trivy-step.sh" "$work/t-bad" "${T[@]}" BLOCKING=false SERVER_URL=http://user:secret@127.0.0.1:1/x
if grep -q 'secret' "$(last_log)"; then echo "FAIL trivy printed the refused trivy-server URL"; fail=1; else echo "ok   trivy does not print a refused trivy-server URL"; fi

# Nothing listens on port 1: the health check fails and the scan runs standalone.
run_case "trivy scans standalone when the server is unreachable" 0 "$work/trivy-step.sh" "$work/t-bad" "${T[@]}" BLOCKING=false SERVER_URL=http://127.0.0.1:1
same_result "trivy with an unreachable server"
grep -q 'did not answer its health check' "$(last_log)" && grep -q '^Vulnerability database for the repository scan: downloaded by this job$' "$LAST_SUMMARY" \
  && echo "ok   trivy reports the unreachable server and the standalone scan" || { echo "FAIL trivy did not report the unreachable server"; fail=1; }

# A real server on a free local port. It reuses the database the standalone
# cases above already downloaded; the client gets an empty cache directory of
# its own, so a database file there means the client downloaded one.
port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
trivy server --listen "127.0.0.1:$port" --cache-dir "$work/trivy-cache" > "$work/server.log" 2>&1 &
server_pid=$!
up=0
for _ in $(seq 1 90); do
  if curl -fsS --max-time 2 -o /dev/null "http://127.0.0.1:$port/healthz" 2>/dev/null; then up=1; break; fi
  kill -0 "$server_pid" 2>/dev/null || break
  sleep 2
done
if [ "$up" != 1 ]; then
  echo "FAIL the test Trivy server did not start"; tail -n 15 "$work/server.log"; fail=1
else
  run_case "trivy scans through a server" 0 "$work/trivy-step.sh" "$work/t-bad" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" TRIVY_CACHE_DIR="$work/client-cache"
  same_result "trivy through a server"
  grep -q "^Vulnerability database for the repository scan: Trivy server http://127.0.0.1:$port\$" "$LAST_SUMMARY" && echo "ok   trivy names the server as its database source" || { echo "FAIL trivy does not name the server as its database source"; fail=1; }
  if [ -e "$work/client-cache/db/trivy.db" ]; then echo "FAIL the client downloaded a vulnerability database although it used the server"; fail=1; else echo "ok   the client downloaded no vulnerability database"; fi

  # The server answers its health check but the scan through it fails: a
  # trivy that refuses --server stands in for a version or protocol mismatch.
  real_trivy="$(command -v trivy)"
  mkdir -p "$work/shim3"
  cat > "$work/shim3/trivy" <<EOF2
#!/usr/bin/env bash
for a in "\$@"; do [ "\$a" = --server ] && { echo "simulated server failure" >&2; exit 1; }; done
exec "$real_trivy" "\$@"
EOF2
  chmod +x "$work/shim3/trivy"
  run_case "trivy scans standalone when the scan through the server fails" 0 "$work/trivy-step.sh" "$work/t-bad" "${T[@]}" BLOCKING=false SERVER_URL="http://127.0.0.1:$port" PATH="$work/shim3:$PATH"
  same_result "trivy after a failed server scan"
  grep -q 'simulated server failure' "$(last_log)" && grep -q 'failed; scanning standalone' "$(last_log)" && grep -q '^Vulnerability database for the repository scan: downloaded by this job$' "$LAST_SUMMARY" \
    && echo "ok   trivy reports the failed server scan and the standalone scan" || { echo "FAIL trivy did not report the failed server scan"; fail=1; }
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
