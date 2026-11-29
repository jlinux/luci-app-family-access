#!/bin/sh
set -eu
fixture=${1:?Usage: lab/test_openwrt_packages.sh FIXTURE_DIRECTORY PACKAGE_DIRECTORY}
artifacts=${2:?Usage: lab/test_openwrt_packages.sh FIXTURE_DIRECTORY PACKAGE_DIRECTORY}
fixture=$(CDPATH='' cd -- "$fixture" && pwd)
artifacts=$(CDPATH='' cd -- "$artifacts" && pwd)
docker run --rm --network none --pull never \
    --cap-add NET_ADMIN --cap-add SYS_ADMIN \
    --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
    --mount "type=bind,src=$fixture,dst=/fixture,readonly" \
    --mount "type=bind,src=$artifacts,dst=/artifacts,readonly" \
    alpine:3.22 sh -ec '
mkdir /openwrt
tar -xzf /fixture/openwrt-24.10.5-x86-64-rootfs.tar.gz -C /openwrt
cp /fixture/*.ipk /artifacts/*.ipk /openwrt/tmp/
mkdir -p /openwrt/tmp/lock /openwrt/tmp/run/ubus
mount --bind /dev /openwrt/dev
mount -t proc proc /openwrt/proc
chroot /openwrt /sbin/ubusd -s /var/run/ubus/ubus.sock &
sleep .4
chroot /openwrt /sbin/procd &
sleep .4
chroot /openwrt /etc/init.d/rpcd start
sleep .4
chroot /openwrt /bin/sh -es <<\OPENWRT
opkg install /tmp/ip-full_*.ipk /tmp/libbpf1_*.ipk /tmp/libelf1_*.ipk /tmp/zlib_*.ipk
opkg --noaction install /tmp/family-*.ipk /tmp/luci-app-family-*.ipk
uci -q delete system.@system[0].zonename || true
printf "%s\n" CST-8 > /tmp/TZ
mkdir -p /etc/family-access
printf "%s\n" "{broken" > /etc/family-access/usage.json
opkg install /tmp/family-*.ipk /tmp/luci-app-family-*.ipk
test -s /www/luci-static/resources/view/family-access/overview.js
test -s /usr/share/luci/menu.d/luci-app-family-access.json
test -s /usr/share/rpcd/acl.d/luci-app-family-access.json
sleep 1
ubus -v list family-access
ubus call service list | jsonfilter -e "@[\"family-accessd\"].instances.instance1.running" | grep -x true
ubus call family-access status | jsonfilter -e "@.ok" | grep -x true
ubus call family-access status | jsonfilter -e "@.state.updated" | grep -E "\+08:00$"
test -f /etc/family-access/usage.json.corrupt-*
grep -Fx /etc/family-access/settings.json /lib/upgrade/keep.d/family-accessd
grep -Fx /etc/family-access/usage.json /lib/upgrade/keep.d/family-accessd

rule="{\"rule\":\"{\\\"id\\\":\\\"02:00:00:00:00:99\\\",\\\"name\\\":\\\"fixture\\\",\\\"mode\\\":\\\"record\\\",\\\"paused\\\":true,\\\"windows\\\":[]}\",\"remove\":false}"
ubus call family-access change "$rule" | jsonfilter -e "@.ok" | grep -x true
ubus call family-access status | jsonfilter -e "@.policies[0].mode" | grep -x record
test -s /etc/family-access/settings.json
if nft list table inet family_access >/dev/null 2>&1; then
    exit 1
fi
printf "%s\n" "{broken" > /etc/family-access/settings.json
revision=$(ubus call family-access status | jsonfilter -e "@.revision")
test -n "$revision"
ubus call family-access repair "{\"revision\":\"$revision\",\"index\":-1}" | jsonfilter -e "@.ok" | grep -x true
test -f /etc/family-access/settings.json.corrupt-*
ubus call family-access change "$rule" | jsonfilter -e "@.ok" | grep -x true
printf "%s\n" "[]" > /etc/family-access/usage.json
sysupgrade -l | grep -Fx /etc/family-access/settings.json
sysupgrade -l | grep -Fx /etc/family-access/usage.json
opkg remove luci-app-family-access
opkg remove family-accessd
test -s /etc/family-access/settings.json
test ! -e /usr/sbin/family-accessd
test ! -e /www/luci-static/resources/view/family-access/overview.js
test ! -e /etc/rc.d/S98family-accessd
if ubus list | grep -qx family-access; then
    exit 1
fi
printf "%s\n" "Package install, RPC, record mode and removal passed"
OPENWRT
'
