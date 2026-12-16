#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PREFIX="${PREFIX:-$HOME/.local}"
LIB_ROOT="$PREFIX/lib/veyra-sentinel"
VERSION_DIR="$LIB_ROOT/1.0.0"
BIN_DIR="$PREFIX/bin"
LAUNCHER="$BIN_DIR/veyra-sentinel"
TMP_DIR=""
BACKUP_DIR=""

fail() { printf 'ERROR: %s\n' "$1" >&2; exit 1; }

command -v python3 >/dev/null 2>&1 || fail "Python 3 is required."
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || fail "Python 3.10 or newer is required."
[[ -d "$SCRIPT_DIR/veyra_sentinel" ]] || fail "veyra_sentinel package directory is missing."

mkdir -p "$LIB_ROOT" "$BIN_DIR"
TMP_DIR="$(mktemp -d "$LIB_ROOT/.install.XXXXXX")"
trap '[[ -n "$TMP_DIR" && -d "$TMP_DIR" ]] && rm -rf -- "$TMP_DIR"; [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" && ! -d "$VERSION_DIR" ]] && mv -- "$BACKUP_DIR" "$VERSION_DIR" || true' EXIT

cp -a "$SCRIPT_DIR/veyra_sentinel" "$TMP_DIR/veyra_sentinel"
python3 -m py_compile "$TMP_DIR/veyra_sentinel"/*.py || fail "Python compilation failed."

cat > "$TMP_DIR/veyra-sentinel" <<LAUNCHER
#!/usr/bin/env bash
VEYRA_PACKAGE_DIR="$VERSION_DIR" exec python3 -c 'import os, sys; sys.path.insert(0, os.environ["VEYRA_PACKAGE_DIR"]); from veyra_sentinel.cli import main; raise SystemExit(main())' "\$@"
LAUNCHER
chmod 755 "$TMP_DIR/veyra-sentinel"

if [[ -d "$VERSION_DIR" ]]; then
    BACKUP_DIR="$LIB_ROOT/.1.0.0.backup.$$"
    mv -- "$VERSION_DIR" "$BACKUP_DIR"
fi
mv -- "$TMP_DIR/veyra_sentinel" "$VERSION_DIR"
install -m 755 "$TMP_DIR/veyra-sentinel" "$LAUNCHER.tmp.$$"
mv -f -- "$LAUNCHER.tmp.$$" "$LAUNCHER"

if [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" ]]; then
    rm -rf -- "$BACKUP_DIR"
    BACKUP_DIR=""
fi
rm -rf -- "$TMP_DIR"
TMP_DIR=""
trap - EXIT

printf 'Veyra Sentinel 1.0.0 installed: %s\n' "$LAUNCHER"
printf 'Run it with: veyra-sentinel\n'
case ":${PATH}:" in
    *":$BIN_DIR:"*) ;;
    *) printf 'Add %s to PATH if the command is not found.\n' "$BIN_DIR" ;;
esac
