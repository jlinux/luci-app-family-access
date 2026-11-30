#!/bin/sh
set -eu
stage=$1
f=/etc/openclash/custom/openclash_custom_overwrite.sh
expected=$(sha256sum "$stage/overwrite-before.sh" | awk '{print $1}')
actual=$(sha256sum "$f" | awk '{print $1}')
test "$expected" = "$actual"
test "$(sha256sum "$stage/runtime-before.yaml" | awk '{print $1}')" = "$(sha256sum /etc/openclash/Home.yaml | awk '{print $1}')"
test "$(sha256sum "$stage/uci-before" | awk '{print $1}')" = "$(sha256sum /etc/config/openclash | awk '{print $1}')"
install_candidate="$f.family-access-new"
cp "$stage/overwrite-candidate.sh" "$install_candidate"
chmod 755 "$install_candidate"
sh -n "$install_candidate"
touch "$stage/pending"
setsid /bin/sh "$stage/rollback.sh" "$stage" delayed < /dev/null > "$stage/rollback.private" 2>&1 &
mv -f "$install_candidate" "$f"
rm -f /tmp/openclash.change
/etc/init.d/openclash restart
touch "$stage/restart-command-complete"
