set -eu
stage=$1
sed '/^mode=/,$d' "$stage/health.sh" > "$stage/controller.sh"
. "$stage/controller.sh"
payload=/var/run/family-access/family-access-category-rules.yaml
provider=/providers/rules/family-access-schedule
value='AND,((SRC-IP-CIDR,192.0.2.254/32),(DOMAIN,family-access-deployment.example))'
candidate=$(mktemp "${payload}.test.XXXXXXXX")
restore=$(mktemp "${payload}.restore.XXXXXXXX")
test "$(cat "$payload")" = 'payload: []'
printf "payload:\n  - '%s'\n" "$value" > "$candidate"
cp "$payload" "$restore"
sentinel_sha=$(sha256sum "$candidate" | awk '{print $1}')
cleanup() {
    actual=$(sha256sum "$payload" | awk '{print $1}')
    if [ "$actual" = "$sentinel_sha" ]; then
        mv -f "$restore" "$payload"
    fi
    rm -f "$candidate" "$restore"
    controller "$provider" PUT >/dev/null
}
trap cleanup EXIT
mv -f "$candidate" "$payload"
controller "$provider" PUT >/dev/null
controller /providers/rules | ruby -ryaml -e '
    p=YAML.safe_load(STDIN.read).fetch("providers").fetch("family-access-schedule")
    abort "sentinel did not load" unless p.fetch("ruleCount") == 1
    puts "sentinel_rule_count=1"
'
cleanup
trap - EXIT
controller /providers/rules | ruby -ryaml -e '
    p=YAML.safe_load(STDIN.read).fetch("providers").fetch("family-access-schedule")
    abort "rule set did not clear" unless p.fetch("ruleCount") == 0
    puts "restored_rule_count=0"
'
test "$(cat "$payload")" = 'payload: []'
echo 'original_empty_payload_restored=true'
