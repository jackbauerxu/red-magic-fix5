#!/bin/bash
set -eu
script_directory="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
source_directory="$(CDPATH= cd -- "$script_directory/.." && pwd)"
if [ "$(/usr/bin/uname -s)" != Darwin ]; then
  echo "此入口仅用于 Mac 本机开发封装。"
  exit 1
fi
case "$(/usr/bin/uname -m)" in
  arm64) desktop_target=darwin-arm64 ;;
  x86_64) desktop_target=darwin-x64 ;;
  *) echo "此 Mac 架构不在固定发行清单内。"; exit 1 ;;
esac
if ! command -v python3 >/dev/null 2>&1; then
  echo "需要先准备 Python 3.10 或更高版本，再重新打开本入口。"
  exit 1
fi
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' || {
  echo "需要 Python 3.10 或更高版本。"; exit 1;
}
archive_name="$(python3 - "$source_directory/desktop/electron.lock.json" "$desktop_target" <<'PY'
import json, re, sys
from pathlib import Path
lock = json.loads(Path(sys.argv[1]).read_text())
name = lock["targets"][sys.argv[2]]["archive"]
if not isinstance(name, str) or not re.fullmatch(r"electron-v[0-9]+\.[0-9]+\.[0-9]+-darwin-(?:arm64|x64)\.zip", name):
    raise SystemExit("固定 Electron 归档名称无效。")
print(name)
PY
)"
archive_path="$source_directory/vendor/$archive_name"
if [ ! -f "$archive_path" ]; then
  echo "缺少固定 Electron 归档，请使用包含 vendor 文件夹的 Mac 构建套件。"
  exit 1
fi
mkdir -p "$source_directory/Builds"
output_path="$source_directory/Builds/Red-Magic-$desktop_target-$(/bin/date +%Y%m%d-%H%M%S)-$$"
python3 "$source_directory/packaging/desktop_build.py" \
  --target "$desktop_target" --electron-archive "$archive_path" \
  --output "$output_path" --adhoc-macos
echo
echo "本机开发封装与 ad-hoc 校验已完成。它不等于开发者正式签名或 Apple 公证。"
echo "应用位置：$output_path/Red-Magic-Desktop/Red Magic.app"
/usr/bin/open "$output_path/Red-Magic-Desktop"
