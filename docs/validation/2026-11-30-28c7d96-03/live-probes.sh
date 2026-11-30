date -Iseconds
opkg list-installed | grep -E '^(family-accessd|luci-app-openclash) '
/etc/openclash/clash -v | head -n1
sha256sum /etc/openclash/GeoSite.dat | awk '{print "current_geosite_sha256=" $1}'
ubus call family-access status | jsonfilter -e '@.state.can_enforce' -e '@.state.category_issue' -e '@.state.timezone' -e '@.policies[*].mode' -e '@.policies[*].categories.deny[*]'
for name in www.bilibili.com api.bilibili.com; do
 ips=$(nslookup "$name" 127.0.0.1 | awk '/^Address: / && $2 ~ /^[0-9]+\./ && $2 != "127.0.0.1" {print $2}' | sort -u)
 total=0
 bypass=0
 for ip in $ips; do
    total=$((total+1))
    if nft get element inet fw4 china_ip_route "{ $ip }" >/dev/null 2>&1 && ! nft get element inet fw4 china_ip_route_pass "{ $ip }" >/dev/null 2>&1; then bypass=$((bypass+1)); fi
 done
 printf '%s resolved_ipv4=%s matches_direct_bypass=%s\n' "$name" "$total" "$bypass"
done
nft -s list table inet fw4 | awk '/^\tchain /{chain=$2} /ip daddr @china_ip_route ip daddr != @china_ip_route_pass counter return/{print "bypass_chain=" chain; print "bypass_action=return"}'
awk '/parse classical rule .*list douyin not found/{n++} END {print "missing_douyin_errors_in_current_log=" n+0}' /tmp/openclash.log
