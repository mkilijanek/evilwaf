#!/usr/bin/env sh
set -eu

if [ "$#" -eq 0 ]; then
  exec python3 -m evilwaf.cli -h
fi

exec python3 -m evilwaf.cli "$@"
