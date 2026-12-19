#!/usr/bin/env bash
# CI local: pruebas, tipos, lint y formato con las versiones fijadas en uv.lock (decisión 32).
# Ejecuta los cuatro pasos aunque falle alguno y sale con código distinto de cero si falla alguno.
set -u
cd "$(dirname "$0")/.."

failed=0
step() {
    echo "==> $*"
    if ! "$@"; then
        echo "FALLO: $*" >&2
        failed=1
    fi
}

step uv run --frozen pytest -q tests/test_*.py
step uv run --frozen mypy
step uv run --frozen ruff check .
step uv run --frozen ruff format --check .

if [ "$failed" -ne 0 ]; then
    echo "check: hay fallos" >&2
    exit 1
fi
echo "check: todo en verde"
