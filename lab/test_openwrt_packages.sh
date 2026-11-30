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
cat > /etc/family-access/usage.json <<\HISTORICAL
[{"date":"2026-10-01","devices":{},"targets":{"02:00:00:00:00:99":{"historical.example|198.51.100.80":{"upload":1,"download":0}}}}]
HISTORICAL
mkdir -p /etc/family-access/domains
cat > /etc/family-access/domains/02:00:00:00:00:98.json <<\OLDMAP
{"rolled-out.example|198.51.100.81":{"last_seen":"2026-10-02","sources":1}}
OLDMAP
cat > /etc/family-access/domains/02:00:00:00:00:99.json <<\OLDMAP
{"rolled-out.example|198.51.100.81":{"last_seen":"2026-10-03","sources":2}}
OLDMAP
opkg install /tmp/family-*.ipk /tmp/luci-app-family-*.ipk
test -s /www/luci-static/resources/view/family-access/overview.js
style_digest=$(sha256sum /www/luci-static/resources/family-access/overview.css | awk "{ print \$1 }")
grep -F "family-access/overview.css?v=$style_digest" /www/luci-static/resources/view/family-access/overview.js
test -s /usr/share/luci/menu.d/luci-app-family-access.json
test -s /usr/share/rpcd/acl.d/luci-app-family-access.json
sleep 1
ubus -v list family-access
ubus call service list | jsonfilter -e "@[\"family-accessd\"].instances.instance1.running" | grep -x true
ubus call family-access status | jsonfilter -e "@.ok" | grep -x true
ubus call family-access subscriptions "{\"page\":0,\"query\":\"\"}" | jsonfilter -e "@.enabled" | grep -x false
test ! -e /etc/family-access/rules
ubus call family-access subscription_change "{\"id\":\"catalog\",\"action\":\"enable\"}" | jsonfilter -e "@.ok" | grep -x true
ubus call family-access subscriptions "{\"page\":0,\"query\":\"\"}" | jsonfilter -e "@.enabled" | grep -x true
ubus call family-access subscription_change "{\"id\":\"catalog\",\"action\":\"disable\"}" | jsonfilter -e "@.ok" | grep -x true
ubus call family-access subscriptions "{\"page\":0,\"query\":\"\"}" | jsonfilter -e "@.enabled" | grep -x false
ubus call family-access status | jsonfilter -e "@.state.updated" | grep -E "\+08:00$"
grep -Fx /etc/family-access/settings.json /lib/upgrade/keep.d/family-accessd
grep -Fx /etc/family-access/usage.json /lib/upgrade/keep.d/family-accessd

rule="{\"rule\":\"{\\\"id\\\":\\\"02:00:00:00:00:99\\\",\\\"name\\\":\\\"fixture\\\",\\\"mode\\\":\\\"record\\\",\\\"paused\\\":true,\\\"windows\\\":[]}\",\"remove\":false}"
ubus call family-access change "$rule" | jsonfilter -e "@.ok" | grep -x true
ubus call family-access status | jsonfilter -e "@.policies[0].mode" | grep -x record
test -s /etc/family-access/settings.json
category_rule="{\"rule\":\"{\\\"id\\\":\\\"192.0.2.15\\\",\\\"name\\\":\\\"category-fixture\\\",\\\"mode\\\":\\\"record\\\",\\\"categories\\\":{\\\"allow\\\":[\\\"education\\\"],\\\"deny\\\":[\\\"games\\\"]}}\"}"
ubus call family-access change "$category_rule" | jsonfilter -e "@.ok" | grep -x true
ubus call family-access status | jsonfilter -e "@.policies[1].categories.deny[0]" | grep -x games
revision=$(ubus call family-access status | jsonfilter -e "@.revision")
shared="{\"categories\":\"[\\\"video\\\"]\",\"revision\":\"$revision\"}"
ubus call family-access shared_category_deny_change "$shared" | jsonfilter -e "@.ok" | grep -x true
ubus call family-access status | jsonfilter -e "@.shared_category_deny[0]" | grep -x video
ubus call family-access shared_category_deny_change "$shared" | jsonfilter -e "@.ok" | grep -x false
revision=$(ubus call family-access status | jsonfilter -e "@.revision")
ubus call family-access shared_category_deny_change "{\"categories\":\"[]\",\"revision\":\"$revision\"}" | jsonfilter -e "@.ok" | grep -x true
test -x /usr/libexec/family-access-openclash
if nft list table inet family_access >/dev/null 2>&1; then
    exit 1
fi
printf "%s\n" "{broken" > /etc/family-access/settings.json
revision=$(ubus call family-access status | jsonfilter -e "@.revision")
test -n "$revision"
ubus call family-access repair "{\"revision\":\"$revision\",\"index\":-1}" | jsonfilter -e "@.ok" | grep -x true
test -f /etc/family-access/settings.json.corrupt-*
ubus call family-access change "$rule" | jsonfilter -e "@.ok" | grep -x true
mapping="{\"page\":0,\"query\":\"historical.example\"}"
for attempt in 1 2 3 4 5; do
    test -s /etc/family-access/domain-map.db && break
    sleep 1
done
ubus call family-access mappings "$mapping" | jsonfilter -e "@.rows[0].last_seen" | grep -Fx 2026-10-01
merged=$(ubus call family-access mappings "{\"page\":0,\"query\":\"rolled-out.example\"}")
test "$(printf "%s\n" "$merged" | jsonfilter -e "@.total")" = 1
test "$(printf "%s\n" "$merged" | jsonfilter -e "@.rows[0].sources")" = 3
test "$(printf "%s\n" "$merged" | jsonfilter -e "@.rows[0].last_seen")" = 2026-10-03
ubus call family-access targets "{\"id\":\"02:00:00:00:00:99\",\"day\":\"2026-10-01\"}" | jsonfilter -e "@.rows[0].domain" | grep -Fx historical.example
ubus call family-access targets "{\"id\":\"02:00:00:00:00:99\",\"day\":\"2026-10-01\",\"grouped\":true}" | jsonfilter -e "@.groups[0].key" | grep -Fx site:historical.example
ubus call family-access targets "{\"id\":\"02:00:00:00:00:99\",\"day\":\"2026-10-01\",\"target_group\":\"site:historical.example\"}" | jsonfilter -e "@.rows[0].address" | grep -Fx 198.51.100.80
ubus call family-access mapping_export "{\"after\":\"\"}" | jsonfilter -e "@.rows[0].domain" | grep -Fx historical.example
sysupgrade -l | grep -Fx /etc/family-access/domain-map.db
sysupgrade -l | grep -Fx /etc/family-access/usage-summary.json
sysupgrade -l | grep -Fx /etc/family-access/usage-days/2026-10-01.json
sysupgrade -l | grep -Fx /etc/family-access/settings.json
sysupgrade -l | grep -Fx /etc/family-access/usage.json
ubus call family-access mapping_clear "{}" | jsonfilter -e "@.ok" | grep -Fx true
/etc/init.d/family-accessd stop
sleep 1
/etc/init.d/family-accessd start
sleep 1
ubus call family-access mappings "$mapping" | jsonfilter -e "@.total" | grep -Fx 0
ubus call family-access targets "{\"id\":\"02:00:00:00:00:99\",\"day\":\"2026-10-01\"}" | jsonfilter -e "@.rows[0].domain" | grep -Fx historical.example
printf "%s\n" "Global mapping migration, export, clear, restart and sysupgrade retention passed"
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
