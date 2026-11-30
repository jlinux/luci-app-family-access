set -eu
: "${r1_source:?}" "${fixture_source:?}"
audit=$(mktemp -d /tmp/family-openclash-ruby.XXXXXXXX)
trap 'rm -rf "$audit"' EXIT
cd "$audit"
ubus call system board | jsonfilter -e '@.release.version' -e '@.release.target'
ruby -v
opkg status luci-app-openclash | awk '/^Version:|^Depends:/'
opkg status family-accessd | awk '/^Version:/'
for lib in yaml fileutils tempfile; do
    ruby -e 'begin; require ARGV[0]; puts "#{ARGV[0]}=ok"; rescue LoadError; puts "#{ARGV[0]}=missing"; end' "$lib"
done

printf '%s' "$r1_source" | ruby -e 'print STDIN.read.unpack1("m0")' > r1.rb
printf '%s' "$fixture_source" | ruby -e 'print STDIN.read.unpack1("m0")' > fixture.yaml
cp fixture.yaml r1.yaml
if ruby ./r1.rb r1.yaml > r1.log 2>&1; then
    echo r1_unexpected_success
    exit 1
fi
test "$(sed -n 's/.*cannot load such file -- \(fileutils\).*/\1/p' r1.log)" = fileutils
ruby -e 'abort "r1 changed config" unless File.binread("fixture.yaml") == File.binread("r1.yaml")'
printf '%s\n' 'r1_failed_before_config_update=cannot load such file -- fileutils (LoadError)'
sha256sum /usr/libexec/family-access-openclash | awk '{print "installed_hook_sha256=" $1}'

mkdir openclash
sed -e "s|/var/run/family-access/|$audit/run/|g" -e "s|/etc/openclash/|$audit/openclash/|g" /usr/libexec/family-access-openclash > r2.rb
cp fixture.yaml r2.yaml
ruby ./r2.rb r2.yaml
ruby ./r2.rb r2.yaml
ruby -ryaml -e '
    original = YAML.load_file("fixture.yaml")
    config = YAML.load_file("r2.yaml")
    anchor = "RULE-SET,family-access-schedule,REJECT"
    provider = config.fetch("rule-providers").delete("family-access-schedule")
    abort "missing provider" unless provider == {"type"=>"file", "behavior"=>"classical", "format"=>"yaml", "path"=>"./family-access-category-rules.yaml"}
    abort "missing leading anchor" unless config.fetch("rules").shift == anchor
    abort "changed existing configuration" unless config == original
    payload = "openclash/family-access-category-rules.yaml"
    abort "bad provider symlink" unless File.symlink?(payload) && File.readlink(payload) == File.expand_path("run/family-access-category-rules.yaml")
    abort "bad provider payload" unless YAML.load_file("run/family-access-category-rules.yaml") == {"payload"=>[]}
    puts "r2_candidate_yaml_and_idempotence=ok"
'

if grep -qF /usr/libexec/family-access-openclash /etc/openclash/custom/openclash_custom_overwrite.sh; then
    echo overwrite_registration=present
else
    echo overwrite_registration=absent
fi
awk '/RULE-SET,family-access-schedule,REJECT/ {n++} END {print "active_yaml_family_rule_count=" n+0}' /etc/openclash/Home.yaml
