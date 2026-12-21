#!/usr/bin/env bash
set -uo pipefail

# Значения по умолчанию (переопределяются флагами при запуске)
HOST_ID=1
EXPECTED_HOSTS=3
WAIT_PEERS=1
IFACE="enp1s0f0"
DEST_MAC="03:00:00:00:00:01"
PAYLOAD_BYTES=1400
CHUNK_BYTES=1400
PERIOD_US=500
CYCLES=100000
TIMEOUT_US=185
RT_CPU=""
RT_PRIO=80
LOCK_MEM=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJ_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SRC="${PROJ_DIR}/src/rt_mill_net.c"
HDR="${PROJ_DIR}/src/protocol.h"
BIN="${PROJ_DIR}/rt_mill_net"

if [[ ! -f "$SRC" ]]; then
    echo "Ошибка: исходный файл '$SRC' не найден." >&2
    exit 1
fi

FORCE_REBUILD=0
SHOW_HELP=0
USER_ARGS=()

i=1
argc=$#
args=("$@")
while [[ $i -le $argc ]]; do
    arg="${args[$((i-1))]}"
    case "$arg" in
        --rebuild)
            FORCE_REBUILD=1
            ;;
        -h|--help)
            SHOW_HELP=1
            USER_ARGS+=("$arg")
            ;;
        --host-id)
            USER_ARGS+=("$arg")
            if [[ $i -lt $argc ]]; then
                i=$((i + 1))
                HOST_ID="${args[$((i-1))]}"
                USER_ARGS+=("$HOST_ID")
            fi
            ;;
        --host-id=*)
            HOST_ID="${arg#--host-id=}"
            USER_ARGS+=("$arg")
            ;;
        --cpu)
            USER_ARGS+=("$arg")
            if [[ $i -lt $argc ]]; then
                i=$((i + 1))
                RT_CPU="${args[$((i-1))]}"
                USER_ARGS+=("$RT_CPU")
            fi
            ;;
        --cpu=*)
            RT_CPU="${arg#--cpu=}"
            USER_ARGS+=("$arg")
            ;;
        *)
            USER_ARGS+=("$arg")
            ;;
    esac
    i=$((i + 1))
done

# Подбор безопасного ядра, если --cpu не задан явно:
# ПК 1: ядра 1 и 3 недоступны -> выбираем CPU 2
# ПК 2 и ПК 3: 2 ядра (0 и 1) -> выбираем CPU 1
if [[ -z "$RT_CPU" ]]; then
    if [[ "$HOST_ID" == "1" && -f /sys/devices/system/cpu/cpu2/online ]] || [[ "$HOST_ID" == "1" && -d /sys/devices/system/cpu/cpu2 ]]; then
        RT_CPU=2
    elif [[ -d /sys/devices/system/cpu/cpu1 ]]; then
        RT_CPU=1
    else
        RT_CPU=0
    fi
fi

# Автосборка без внешних библиотек (только стандартный gcc)
if [[ $FORCE_REBUILD -eq 1 || ! -x "$BIN" || "$SRC" -nt "$BIN" || "$HDR" -nt "$BIN" ]]; then
    if ! command -v gcc >/dev/null 2>&1; then
        echo "Ошибка: компилятор gcc не найден." >&2
        exit 1
    fi
    echo "[BUILD] Компиляция $SRC -> $BIN ..."
    gcc -std=gnu11 -O3 -march=native -mtune=native -DNDEBUG -Wall -Wextra -pthread "$SRC" -o "$BIN" || exit 1
fi

if [[ $SHOW_HELP -eq 1 ]]; then
    "$BIN" --help
    echo "  --rebuild                Принудительно пересобрать бинарный файл"
    exit 0
fi

if [[ $EUID -ne 0 ]]; then
    exec sudo bash "$0" "${USER_ARGS[@]}"
fi

declare -A ORIG_GOVERNOR
declare -A ORIG_SYSCTL
OFFLINED_SIBLINGS=()
ORIG_THP_ENABLED=""
ORIG_THP_DEFRAG=""
CLEANED_UP=0

cleanup() {
    if [[ $CLEANED_UP -eq 1 ]]; then
        return
    fi
    CLEANED_UP=1
    set +e

    exec 3>&- 2>/dev/null

    for sib in "${OFFLINED_SIBLINGS[@]}"; do
        echo 1 > "/sys/devices/system/cpu/cpu${sib}/online" 2>/dev/null
    done

    for gov_file in "${!ORIG_GOVERNOR[@]}"; do
        echo "${ORIG_GOVERNOR[$gov_file]}" > "$gov_file" 2>/dev/null
    done

    if [[ -n "$ORIG_THP_ENABLED" && -w /sys/kernel/mm/transparent_hugepage/enabled ]]; then
        echo "$ORIG_THP_ENABLED" > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null
    fi
    if [[ -n "$ORIG_THP_DEFRAG" && -w /sys/kernel/mm/transparent_hugepage/defrag ]]; then
        echo "$ORIG_THP_DEFRAG" > /sys/kernel/mm/transparent_hugepage/defrag 2>/dev/null
    fi

    for key in "${!ORIG_SYSCTL[@]}"; do
        sysctl -w "${key}=${ORIG_SYSCTL[$key]}" >/dev/null 2>&1
    done

    echo "[RESTORE] Параметры ядра и энергосбережения возвращены в исходное состояние."
}

trap cleanup EXIT INT TERM

echo "[RT-TUNE] Разгон ядра Linux для ПК ${HOST_ID} (целевое RT-ядро: CPU=${RT_CPU})..."

# 1. Запрет глубоких C-states (держать C0)
if [[ -w /dev/cpu_dma_latency ]]; then
    exec 3>/dev/cpu_dma_latency
    printf '\x00\x00\x00\x00' >&3
fi

# 2. Отключение SMT-близнеца для целевого ядра (ядро 0 никогда не трогаем)
SIB_FILE="/sys/devices/system/cpu/cpu${RT_CPU}/topology/thread_siblings_list"
if [[ "$RT_CPU" =~ ^[0-9]+$ && "$RT_CPU" -gt 0 && -f "$SIB_FILE" ]]; then
    SIBLINGS=$(tr ',' '\n' < "$SIB_FILE" | awk -F'-' '{
        if (NF == 2) { for (i=$1; i<=$2; i++) print i }
        else print $1
    }')
    for sib in $SIBLINGS; do
        if [[ "$sib" != "$RT_CPU" && "$sib" != "0" && -w "/sys/devices/system/cpu/cpu${sib}/online" ]]; then
            if [[ "$(cat "/sys/devices/system/cpu/cpu${sib}/online")" == "1" ]]; then
                echo 0 > "/sys/devices/system/cpu/cpu${sib}/online" 2>/dev/null && OFFLINED_SIBLINGS+=("$sib")
            fi
        fi
    done
fi

# 3. Максимальная частота CPU (performance)
for gov_file in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
    if [[ -f "$gov_file" ]]; then
        ORIG_GOVERNOR["$gov_file"]="$(cat "$gov_file")"
        echo "performance" > "$gov_file" 2>/dev/null || true
    fi
done

# 4. Отключение Transparent Huge Pages
if [[ -w /sys/kernel/mm/transparent_hugepage/enabled ]]; then
    ORIG_THP_ENABLED="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^\[.*\]$/) {gsub(/[\[\]]/,"",$i); print $i}}' /sys/kernel/mm/transparent_hugepage/enabled)"
    echo never > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || true
fi
if [[ -w /sys/kernel/mm/transparent_hugepage/defrag ]]; then
    ORIG_THP_DEFRAG="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^\[.*\]$/) {gsub(/[\[\]]/,"",$i); print $i}}' /sys/kernel/mm/transparent_hugepage/defrag)"
    echo never > /sys/kernel/mm/transparent_hugepage/defrag 2>/dev/null || true
fi

# 5. Настройки sysctl для снижения джиттера
SYSCTL_TARGETS=(
    "kernel.sched_rt_runtime_us=-1"
    "kernel.nmi_watchdog=0"
    "kernel.watchdog=0"
    "kernel.numa_balancing=0"
    "vm.stat_interval=60"
    "net.core.rmem_max=16777216"
    "net.core.wmem_max=16777216"
    "net.core.netdev_max_backlog=16384"
)

for entry in "${SYSCTL_TARGETS[@]}"; do
    key="${entry%%=*}"
    val="${entry#*=}"
    if cur="$(sysctl -n "$key" 2>/dev/null)"; then
        ORIG_SYSCTL["$key"]="$cur"
        sysctl -w "${key}=${val}" >/dev/null 2>&1 || true
    fi
done

DEFAULT_ARGS=(
    --host-id "$HOST_ID"
    --expected-hosts "$EXPECTED_HOSTS"
    --wait-peers "$WAIT_PEERS"
    --iface "$IFACE"
    --dest-mac "$DEST_MAC"
    --payload "$PAYLOAD_BYTES"
    --chunk "$CHUNK_BYTES"
    --period-us "$PERIOD_US"
    --cycles "$CYCLES"
    --timeout-us "$TIMEOUT_US"
    --cpu "$RT_CPU"
    --rt-prio "$RT_PRIO"
    --lock-mem "$LOCK_MEM"
)

# Запуск на служебном ядре 0 (там остаётся Discovery), RT-поток сам перейдёт на RT_CPU
if [[ "$RT_CPU" =~ ^[0-9]+$ && "$RT_CPU" -gt 0 ]]; then
    taskset -c 0 "$BIN" "${DEFAULT_ARGS[@]}" "${USER_ARGS[@]}"
else
    "$BIN" "${DEFAULT_ARGS[@]}" "${USER_ARGS[@]}"
fi
