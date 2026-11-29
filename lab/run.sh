#!/bin/sh
set -eu

project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
image=${FAMILY_ACCESS_LAB_IMAGE:-python:3.14-alpine}
host_lib=/usr/lib/x86_64-linux-gnu

docker run --rm --network none --pull never \
    --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    --mount "type=bind,src=$project_dir/lab,dst=/lab,readonly" \
    --mount "type=bind,src=/usr/sbin/nft,dst=/host/nft,readonly" \
    --mount "type=bind,src=/usr/sbin/ip,dst=/host/ip,readonly" \
    --mount "type=bind,src=/usr/bin/unshare,dst=/host/unshare,readonly" \
    --mount "type=bind,src=/usr/bin/nsenter,dst=/host/nsenter,readonly" \
    --mount "type=bind,src=$host_lib,dst=/host/lib,readonly" \
    "$image" python -u /lab/test_policy.py
