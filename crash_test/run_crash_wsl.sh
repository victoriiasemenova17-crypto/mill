#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJ_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SRC="${SCRIPT_DIR}/trigger_crash.c"
BIN="${PROJ_DIR}/rt_crash_demo"

echo "[CRASH] Сборка с отладочными символами (-g -O0)..."
gcc -std=gnu11 -O0 -g -Wall -Wextra "$SRC" -o "$BIN" || exit 1

echo "[CRASH] Разрешение записи core dump (ulimit -c unlimited)..."
ulimit -c unlimited

# В WSL core обычно сохраняется в текущую папку как 'core' или 'core.<pid>'
rm -f "${PROJ_DIR}/core" "${PROJ_DIR}/core."*
cd "$PROJ_DIR"

echo "[CRASH] Запуск rt_crash_demo..."
set +e
"$BIN"
RC=$?
set -e
echo "[CRASH] Процесс завершился с кодом ${RC} (139 = SIGSEGV)."

CORE_FILE="$(ls -t core core.* 2>/dev/null | head -n 1 || true)"
if [[ -n "$CORE_FILE" ]]; then
    echo "[CRASH] Найден файл дампа: ${PROJ_DIR}/${CORE_FILE}"
    if command -v gdb >/dev/null 2>&1; then
        echo "[GDB] Автоматический разбор стека:"
        gdb -batch -ex "bt full" -ex "info registers rip rsp rdi rsi" "$BIN" "$CORE_FILE"
    else
        echo "Для анализа выполните: gdb ./rt_crash_demo ./${CORE_FILE}"
    fi
else
    echo "[INFO] Файл core не появился в текущей папке."
    echo "       В WSL проверьте: cat /proc/sys/kernel/core_pattern"
    echo "       При необходимости выполните: echo 'core.%p' | sudo tee /proc/sys/kernel/core_pattern"
fi
