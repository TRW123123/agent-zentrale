#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
(cd python && python3 -m unittest discover -s tests -v)
(cd node && node --test)
