#!/bin/sh
set -eu
here=$(CDPATH='' cd -P "$(dirname "$0")" && pwd)
if ! python3 -I "$here/arbiter_ai.py"; then
    printf '%s\n' 'Check that Python 3.10 or newer with Tk is installed and arbiter_ai.py is beside this launcher.' >&2
    exit 1
fi
