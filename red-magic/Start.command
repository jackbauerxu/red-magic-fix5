#!/usr/bin/env bash
# Open the Chinese console from an unpacked complete toolkit on macOS.
set +x
set -euo pipefail
unset BASH_ENV ENV CDPATH
cgk_start_dir="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
exec bash "$cgk_start_dir/bootstrap.sh" --menu "$@"
