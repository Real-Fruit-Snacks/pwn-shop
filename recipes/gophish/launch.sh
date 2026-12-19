#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
dist=$(CDPATH= cd -- "$script_dir/../tools/gophish/gophish-dist" && pwd)
cd "$dist"
exec "$dist/gophish" "$@"
