#!/usr/bin/env bash
# Sentinel Boundary Full Scan — Weekly Cron
# Runs full scanner suite against 9 real-world projects.
# Compare results with last week to detect regressions.
#
# Usage: ./scripts/boundary_scan.sh [--compare]
# Cron:  0 8 * * 1  cd /path/to/sentinel && ./scripts/boundary_scan.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
RESULTS_DIR="$PROJECT_DIR/testdata/boundary_results"
mkdir -p "$RESULTS_DIR"

TIMESTAMP=$(date +%Y-%m-%d)
RESULT_FILE="$RESULTS_DIR/boundary_${TIMESTAMP}.json"
PREV_FILE=$(ls -t "$RESULTS_DIR"/boundary_*.json 2>/dev/null | head -2 | tail -1 || true)

# ── Test Projects (9 languages) ──
# These are cloned once, updated weekly via git pull.
PROJECTS_DIR="$PROJECT_DIR/testdata/boundary_projects"
mkdir -p "$PROJECTS_DIR"

declare -A PROJECTS=(
  ["javascript"]="https://github.com/expressjs/express.git"
  ["python"]="https://github.com/pallets/flask.git"
  ["java"]="https://github.com/spring-projects/spring-petclinic.git"
  ["go"]="https://github.com/gin-gonic/gin.git"
  ["rust"]="https://github.com/BurntSushi/ripgrep.git"
  ["c"]="https://github.com/redis/redis.git"
  ["cpp"]="https://github.com/leethomason/tinyxml2.git"
  ["ruby"]="https://github.com/heartcombo/devise.git"
  ["php"]="https://github.com/laravel/framework.git"
)

echo "=== Sentinel Boundary Scan — $TIMESTAMP ==="
echo ""

# ── Clone/Update Projects ──
echo ">>> Updating test projects..."
for lang in "${!PROJECTS[@]}"; do
  url="${PROJECTS[$lang]}"
  dir="$PROJECTS_DIR/$lang"

  if [ -d "$dir/.git" ]; then
    echo "  $lang: git pull..."
    git -C "$dir" pull --ff-only origin main 2>/dev/null || git -C "$dir" pull --ff-only origin master 2>/dev/null || true
  else
    echo "  $lang: git clone --depth=1..."
    git clone --depth=1 "$url" "$dir" 2>/dev/null || echo "  $lang: clone failed (network?), skipping"
  fi
done

# ── Run Scans (3 iterations) ──
echo ""
echo ">>> Running full scans (3 iterations each)..."

ITERATIONS=3
declare -A ALL_RESULTS

for iter in $(seq 1 $ITERATIONS); do
  echo "  Iteration $iter/$ITERATIONS..."
  for lang in "${!PROJECTS[@]}"; do
    dir="$PROJECTS_DIR/$lang"
    if [ ! -d "$dir" ]; then
      continue
    fi
    echo "    $lang..."

    # Run sentinel and capture JSON
    OUTPUT=$(cd "$PROJECT_DIR" && go run ./cmd/sentinel/ --format json "$dir" 2>/dev/null || echo '{"error":"scan failed"}')
    SCORE=$(echo "$OUTPUT" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('score',-1))" 2>/dev/null || echo "-1")
    FINDINGS=$(echo "$OUTPUT" | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d.get('findings',[])))" 2>/dev/null || echo "-1")

    key="${lang}_iter${iter}"
    ALL_RESULTS["${key}_score"]=$SCORE
    ALL_RESULTS["${key}_findings"]=$FINDINGS

    echo "      score=$SCORE findings=$FINDINGS"
  done
done

# ── Write Results JSON ──
echo ""
echo ">>> Writing results to $RESULT_FILE..."

python3 -c "
import json, sys
results = {
    'timestamp': '$TIMESTAMP',
    'iterations': $ITERATIONS,
    'projects': {}
}
for lang in '${!PROJECTS[@]}'.split():
    scores = []
    findings = []
    for iter_num in range(1, $ITERATIONS + 1):
        key = f'{lang}_iter{iter_num}'
        scores.append(int('''${ALL_RESULTS[${key}_score]:- -1}'''))
        findings.append(int('''${ALL_RESULTS[${key}_findings]:- -1}'''))
    results['projects'][lang] = {
        'scores': scores,
        'avg_score': sum(scores) / len(scores) if scores else -1,
        'findings': findings,
        'avg_findings': sum(findings) / len(findings) if findings else -1,
    }
with open('$RESULT_FILE', 'w') as f:
    json.dump(results, f, indent=2)
print(json.dumps(results, indent=2))
" 2>/dev/null || echo "Python not available — writing raw results to $RESULT_FILE"

# ── Compare with Previous Week ──
if [ -n "$PREV_FILE" ] && [ -f "$PREV_FILE" ]; then
  echo ""
  echo ">>> Comparing with previous run: $(basename "$PREV_FILE")..."

  python3 -c "
import json, sys

with open('$PREV_FILE') as f:
    prev = json.load(f)
with open('$RESULT_FILE') as f:
    curr = json.load(f)

regressions = []
improvements = []

for lang, data in curr['projects'].items():
    if lang not in prev['projects']:
        continue
    prev_data = prev['projects'][lang]
    prev_avg = prev_data['avg_score']
    curr_avg = data['avg_score']

    delta = curr_avg - prev_avg
    if delta < -10:
        regressions.append(f'{lang}: score {prev_avg:.0f} -> {curr_avg:.0f} ({delta:+.0f})')
    elif delta > 10:
        improvements.append(f'{lang}: score {prev_avg:.0f} -> {curr_avg:.0f} ({delta:+.0f})')

    # Check for zero findings (possible scanner failure)
    if data['avg_findings'] == 0 and prev_data['avg_findings'] > 0:
        regressions.append(f'{lang}: findings dropped from {prev_data[\"avg_findings\"]:.0f} to 0 — POSSIBLE SCANNER FAILURE')

if regressions:
    print('REGRESSIONS:')
    for r in regressions:
        print(f'  - {r}')
    sys.exit(1)
else:
    print('No regressions detected.')

if improvements:
    print('IMPROVEMENTS:')
    for i in improvements:
        print(f'  + {i}')
" 2>/dev/null || echo "(python not available — skipping comparison)"
fi

echo ""
echo "=== Boundary scan complete ==="
echo "Results: $RESULT_FILE"
