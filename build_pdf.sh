#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INPUT="${SCRIPT_DIR}/PROGRAM_METHOD.md"
OUTPUT="${SCRIPT_DIR}/PROGRAM_METHOD.pdf"

if ! command -v pandoc >/dev/null 2>&1; then
    echo "Ошибка: Pandoc не установлен." >&2
    echo "Установите Pandoc и LaTeX-движок (например, XeLaTeX)." >&2
    exit 1
fi

if ! command -v xelatex >/dev/null 2>&1; then
    echo "Ошибка: XeLaTeX не найден. Установите TeX Live или другой LaTeX-дистрибутив." >&2
    exit 1
fi

pandoc "$INPUT" \
    --from markdown+raw_html \
    --pdf-engine=xelatex \
    -V lang=ru-RU \
    -V geometry:margin=20mm \
    -V mainfont="DejaVu Serif" \
    -V monofont="DejaVu Sans Mono" \
    -V fontsize=11pt \
    -o "$OUTPUT"

echo "PDF создан: $OUTPUT"
