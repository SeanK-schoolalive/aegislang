#!/bin/sh
set -eu

cd "$(dirname "$0")"

if [ ! -x .briefcase/cli-venv/bin/python ]; then
    echo "Missing .briefcase/cli-venv; see the Linux build instructions in README.md." >&2
    exit 1
fi

exec .briefcase/cli-venv/bin/python -m briefcase build "$@"
