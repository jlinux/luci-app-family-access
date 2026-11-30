#!/bin/sh
set -eu

mkdir -p /etc/openclash
ln -s /geo.dat /etc/openclash/GeoSite.dat
cp /evidence/hook-fixture.yaml /tmp/openclash.yaml
ruby -c /family-access-openclash
ruby /family-access-openclash /tmp/openclash.yaml
ruby /family-access-openclash /tmp/openclash.yaml
ruby -ryaml -e '
  config = YAML.load_file("/tmp/openclash.yaml")
  fixture = YAML.load_file("/evidence/hook-fixture.yaml")
  abort "existing settings changed" unless config["dns"] == fixture["dns"]
  abort "existing rules changed" unless config["rules"].drop(1) == fixture["rules"]
  abort "existing provider changed" unless config["rule-providers"]["fixture-provider"] == fixture["rule-providers"]["fixture-provider"]
  abort "missing leading rule" unless config["rules"][0] == "RULE-SET,family-access-schedule,REJECT"
  payload = "/etc/openclash/family-access-category-rules.yaml"
  abort "provider is not empty" unless File.symlink?(payload) && YAML.load_file(payload)["payload"] == []
  puts "Idempotent hook, leading category rule, existing settings and empty runtime payload verified."
'
/mihomo -d /etc/openclash -t -f /tmp/openclash.yaml
