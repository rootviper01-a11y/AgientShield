#!/usr/bin/env bash
# =============================================================
# AgentShield — Run all tests
# Usage: bash scripts/run-tests.sh [unit|integration|security|all]
# =============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/backend"

SCOPE="${1:-all}"

case "$SCOPE" in
  unit)
    echo "▶  Running unit tests..."
    pytest tests/unit -v --tb=short
    ;;
  integration)
    echo "▶  Running integration tests..."
    pytest tests/integration -v --tb=short
    ;;
  security)
    echo "▶  Running security invariant tests..."
    pytest tests/security -v --tb=short
    ;;
  all)
    echo "▶  Running all tests with coverage..."
    pytest tests/ -v --tb=short \
      --cov=app \
      --cov-report=term-missing \
      --cov-report=html:htmlcov \
      --cov-fail-under=80
    echo ""
    echo "✅  Coverage report: backend/htmlcov/index.html"
    ;;
  *)
    echo "Unknown scope: $SCOPE. Use: unit | integration | security | all"
    exit 1
    ;;
esac

