#!/bin/sh
set -eu
stage=$1
trigger=${2:-delayed}
if [ "$trigger" = delayed ]; then sleep 180; fi
[ -f "$stage/pending" ] || exit 0
mkdir "$stage/rollback-lock" 2>/dev/null || exit 0
[ -f "$stage/pending" ] || exit 0
f=/etc/openclash/custom/openclash_custom_overwrite.sh
cp -p "$stage/overwrite-before.sh" "$f.restore"
mv -f "$f.restore" "$f"
cp -p "$stage/runtime-before.yaml" /etc/openclash/Home.yaml.restore
mv -f /etc/openclash/Home.yaml.restore /etc/openclash/Home.yaml
provider=/etc/openclash/rule_provider/family-access-category-rules.yaml
if [ "$(readlink "$provider" 2>/dev/null || true)" = ../family-access-category-rules.yaml ]; then
    rm -f "$provider"
fi
rm -f /tmp/openclash.change
/etc/init.d/openclash restart
touch "$stage/rolled-back"
rm -f "$stage/pending"
