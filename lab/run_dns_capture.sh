#!/bin/sh
set -eu
project_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
fixture=$(realpath "${1:?Usage: lab/run_dns_capture.sh OPENWRT_FIXTURE_DIRECTORY}")
work=$(mktemp -d)
trap 'find "$work" -depth -delete' 0
cd "$project_dir/native"
CGO_ENABLED=0 go test -c -o "$work/capture.test" ./cmd/family-accessd
docker run --rm --network none --pull never \
    --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    --mount "type=bind,src=$project_dir/lab,dst=/lab,readonly" \
    --mount "type=bind,src=$work/capture.test,dst=/capture.test,readonly" \
    --mount "type=bind,src=$fixture,dst=/fixture,readonly" \
    --mount "type=bind,src=/usr/sbin/ip,dst=/host/ip,readonly" \
    --mount "type=bind,src=/usr/bin/unshare,dst=/host/unshare,readonly" \
    --mount "type=bind,src=/usr/bin/nsenter,dst=/host/nsenter,readonly" \
    --mount "type=bind,src=/usr/lib/x86_64-linux-gnu,dst=/host/lib,readonly" \
    python:3.14-alpine sh -ec '
mkdir /openwrt
tar -xzf /fixture/openwrt-24.10.5-x86-64-rootfs.tar.gz -C /openwrt
mount --bind /dev /openwrt/dev
python -u /lab/test_dns_capture.py
'
