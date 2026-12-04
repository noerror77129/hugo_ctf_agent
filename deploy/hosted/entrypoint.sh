#!/usr/bin/env bash
# Hosted-mode entrypoint: prepare gateway configs, then run the full benchmark
# with the M2 scheduler (3 platform slots, wave 1 fast scan / wave 2 thinking).
set -euo pipefail

cd /app
export PYTHONUNBUFFERED=1

: "${BENCHMARK_TOKEN:?BENCHMARK_TOKEN is injected by the platform}"
: "${BENCHMARK_BASE_URL:?BENCHMARK_BASE_URL is injected by the platform}"
: "${CTF_MODEL_API_KEY:?CTF_MODEL_API_KEY must be configured in the platform env}"

# The hosted sandbox reaches the model gateway and the benchmark API directly;
# drop any inherited proxy variables (same as the previous hosted image).
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
export NO_PROXY="*" no_proxy="*"

# The hosted container is the isolation boundary. Nested user namespaces are
# commonly denied, so allow workbench scripts to run directly while still
# routing target traffic through the NetBroker proxy.
export CTF_WORKBENCH_UNSANDBOXED=1

python3 deploy/hosted/bootstrap.py

if [ "${HOSTED_DRY_RUN:-0}" = "1" ]; then
    echo "[hosted] dry run complete; skipping batch"
    exit 0
fi

echo "[hosted] starting batch scheduler"
print_summary() {
    python3 deploy/hosted/report_summary.py runs/hosted/blackboard.sqlite3 || true
}
trap print_summary EXIT

set +e
python3 -m ctf_agent batch \
    --config config/agent.hosted.json \
    --scope config/scope.hosted.json \
    --schedule config/schedule.hosted.json \
    --out runs/hosted-report.json
rc=$?
set -e
exit "$rc"
