#!/usr/bin/env bash
# 便捷运行：完整四场景实验，报告写入 ./run/report.json
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p run
exec python3 -m config_audit.runner --work-root ./run --report ./run/report.json "$@"
