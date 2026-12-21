#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJ_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SRC="${SCRIPT_DIR}/fuzz_parser.c"
BIN="${PROJ_DIR}/fuzz_parser"

if command -v afl-gcc >/dev/null 2>&1 && [[ "${1:-}" == "--afl" ]]; then
    echo "[FUZZ] Сборка под AFL (afl-gcc)..."
    afl-gcc -std=gnu11 -O2 -g -Wall -Wextra "$SRC" -o "${BIN}_afl"
    mkdir -p "${SCRIPT_DIR}/out"
    echo "[FUZZ] Запуск afl-fuzz (остановка: Ctrl+C)..."
    exec afl-fuzz -i "${SCRIPT_DIR}/corpus" -o "${SCRIPT_DIR}/out" -- "${BIN}_afl" @@
else
    echo "[FUZZ] Сборка автономного фаззера (без внешних библиотек)..."
    gcc -std=gnu11 -O2 -g -Wall -Wextra -fsanitize=address,undefined "$SRC" -o "$BIN" 2>/dev/null || \
        gcc -std=gnu11 -O2 -g -Wall -Wextra "$SRC" -o "$BIN"
    echo "[FUZZ] Прогон seed-корпуса..."
    for f in "${SCRIPT_DIR}/corpus/"*.bin; do
        "$BIN" "$f"
    done
    ITERS="${1:-200000}"
    echo "[FUZZ] Запуск мутационного фаззинга (${ITERS} итераций)..."
    "$BIN" --standalone "$ITERS"
fi
