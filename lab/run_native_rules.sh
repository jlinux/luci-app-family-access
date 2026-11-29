#!/bin/sh
set -eu
project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
generated=${1:?Usage: lab/run_native_rules.sh RULES_DIRECTORY}
generated=$(CDPATH='' cd -- "$generated" && pwd)
host_lib=/usr/lib/x86_64-linux-gnu
docker run --rm --network none --pull never \
    --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    --mount "type=bind,src=$project_dir/lab,dst=/lab,readonly" \
    --mount "type=bind,src=$generated,dst=/generated,readonly" \
    --mount "type=bind,src=/usr/sbin/nft,dst=/host/nft,readonly" \
    --mount "type=bind,src=/usr/sbin/ip,dst=/host/ip,readonly" \
    --mount "type=bind,src=/usr/bin/unshare,dst=/host/unshare,readonly" \
    --mount "type=bind,src=/usr/bin/nsenter,dst=/host/nsenter,readonly" \
    --mount "type=bind,src=$host_lib,dst=/host/lib,readonly" \
    python:3.14-alpine python -u /lab/test_native_rules.py
