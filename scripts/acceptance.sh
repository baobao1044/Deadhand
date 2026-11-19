#!/usr/bin/env bash
# End-to-end acceptance for the Deadhand vertical slice.
# Usage: scripts/acceptance.sh
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$(pwd)"
BIN="$ROOT/target/debug"
TMP="${TMPDIR:-/tmp}/deadhand-acceptance"
rm -rf "$TMP"
mkdir -p "$TMP"

if curl -s -o /dev/null http://127.0.0.1:8088/health; then
  echo "port 8088 is already in use; stop the existing vulnlab first" >&2
  exit 1
fi

echo "== starting vulnlab =="
"$BIN/vulnlab.exe" >"$TMP/vulnlab.log" 2>&1 &
LAB_PID=$!
cleanup() {
  kill "$LAB_PID" 2>/dev/null || true
  wait "$LAB_PID" 2>/dev/null || true
}
trap cleanup EXIT
for _ in $(seq 1 30); do
  if curl -s -o /dev/null http://127.0.0.1:8088/health; then break; fi
  sleep 0.2
done

echo "== full engagement (mock planner, deterministic core) =="
"$BIN/deadhand.exe" run --target http://127.0.0.1:8088 --mode auto --llm mock \
  >"$TMP/run.log" 2>&1
python - "$TMP/run.log" "$TMP/run.json" <<'PY'
import json, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
start = text.find("{\n")
if start < 0:
    print(text)
    raise SystemExit("no JSON outcome found")
data = json.loads(text[start:])
open(sys.argv[2], "w", encoding="utf-8").write(json.dumps(data, indent=2))
assert data["error"] is None, data["error"]
assert data["validated_findings"] >= 9, data["validated_findings"]
assert data["race_findings"] >= 1, data["race_findings"]
assert data["exposed_secrets"] >= 1, data["exposed_secrets"]
assert data["chain_count"] >= 1, data["chain_count"]
assert data["default_credentials"] >= 1, data["default_credentials"]
assert data["idor_findings"] >= 1, data["idor_findings"]
assert data["xss_browser_confirmed"] >= 1, data["xss_browser_confirmed"]
assert data["discovered_endpoints"] >= 10, data["discovered_endpoints"]
report = data["report"]
for key in ("markdown", "html", "json", "sarif"):
    open(report[key], "rb").close()
assert len(report["case_files"]) >= 9
print("outcome ok: %d validated, %d chains, %d reports" % (
    data["validated_findings"], data["chain_count"], len(report["case_files"])))
PY

echo "== zero false positives on control endpoints =="
python - "$TMP/run.json" <<'PY'
import json, sqlite3, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
db_path = data["db_path"]
db = sqlite3.connect(db_path)
rows = db.execute("""
    SELECT f.title, f.class, e.path
    FROM findings f LEFT JOIN endpoints e ON f.endpoint_id = e.id
""").fetchall()
controls = {"/", "/health", "/api/public", "/static/app.js", "/robots.txt"}
bad = [row for row in rows if row[2] in controls]
assert not bad, bad
classes = {json.loads(row[1]) for row in rows}
expected = {"sql_injection", "xss", "ssrf", "command_injection", "path_traversal", "secret_exposure", "race_condition", "default_credentials", "idor"}
missing = expected - classes
assert not missing, missing
print("control endpoints clean; finding classes:", ", ".join(sorted(classes)))
PY

echo "== HTTP/2 single-packet race =="
"$BIN/deadhand.exe" race \
  --url http://127.0.0.1:8088/checkout \
  --body "coupon=SAVE10&qty=1" \
  --header "content-type: application/x-www-form-urlencoded" \
  --state-url http://127.0.0.1:8088/checkout/state \
  --reset-url http://127.0.0.1:8088/checkout/reset \
  --invariant "coupon_uses<=1" \
  --connections 20 --trials 2 --mode h2 >"$TMP/race.log" 2>&1
grep -q "RACE INVARIANT VIOLATION CONFIRMED" "$TMP/race.log"
echo "race violation confirmed (h2, 20 streams)"

echo "== FSM invariant exploration =="
"$BIN/deadhand.exe" fsm --model fixtures/fsm/cart.json --base http://127.0.0.1:8088 \
  >"$TMP/fsm.log" 2>&1
grep -q "FSM INVARIANT VIOLATION CONFIRMED" "$TMP/fsm.log"
echo "fsm violations confirmed"

echo "== SARIF and HTML report sanity =="
python - "$TMP/run.json" <<'PY'
import json, os, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sarif = json.load(open(data["report"]["sarif"], encoding="utf-8"))
assert sarif["version"] == "2.1.0"
assert len(sarif["runs"][0]["results"]) >= 9
html = open(data["report"]["html"], encoding="utf-8").read()
assert "Deadhand Engagement Report" in html
assert "lab-admin-token" not in html
md = open(data["report"]["markdown"], encoding="utf-8").read()
assert "Attack Chains" in md
print("reports ok: %d sarif results" % len(sarif["runs"][0]["results"]))
PY

echo "ACCEPTANCE PASSED"
