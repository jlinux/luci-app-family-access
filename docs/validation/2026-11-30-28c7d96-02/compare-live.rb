require 'yaml'
load_yaml = ->(path) { YAML.respond_to?(:unsafe_load_file) ? YAML.unsafe_load_file(path) : YAML.load_file(path) }
original = load_yaml.call(ARGV.fetch(0))
candidate = load_yaml.call(ARGV.fetch(1))
key = 'family-access-schedule'
anchor = "RULE-SET,#{key},REJECT"
expected = {'type'=>'file', 'behavior'=>'classical', 'format'=>'yaml', 'path'=>'./family-access-category-rules.yaml'}
abort 'unexpected anchor count or precedence' unless candidate.fetch('rules').count(anchor) == 1 && candidate['rules'].shift == anchor
expected['path'] = './rule_provider/family-access-category-rules.yaml'
abort 'unexpected provider' unless candidate.fetch('rule-providers').delete(key) == expected
candidate.delete('rule-providers') unless original.key?('rule-providers') || !candidate['rule-providers'].empty?
if candidate != original
  changes = (candidate.keys | original.keys).reject { |item| candidate[item] == original[item] }
  known_keys = %w[proxies proxy-groups rules rule-providers proxy-providers dns tun sniffer authentication external-controller mode hosts profile]
  puts "changed_protected_top_level_keys=#{(changes & known_keys).join(',')}"
  puts "other_changed_top_level_key_count=#{(changes - known_keys).length}"
  abort 'unexpected configuration change'
end
%w[rules proxies proxy-groups rule-providers proxy-providers].each { |name| puts "#{name}_preserved=#{original.fetch(name, []).length}" }
puts 'all_existing_yaml_values_equal=true'
