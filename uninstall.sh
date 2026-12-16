#!/usr/bin/env bash
set -Eeuo pipefail
PREFIX="${PREFIX:-$HOME/.local}"
rm -f -- "$PREFIX/bin/veyra-sentinel"
rm -rf -- "$PREFIX/lib/veyra-sentinel/1.0.0"
rmdir --ignore-fail-on-non-empty "$PREFIX/lib/veyra-sentinel" 2>/dev/null || true
printf 'Veyra Sentinel removed. Local reports and baselines were kept.\n'
