#!/usr/bin/ruby
# Run from OpenClash's custom overwrite hook with the generated YAML path.
require 'yaml'
require 'fileutils'
require 'tempfile'

config_file = ARGV.fetch(0)
handle = 'family-access-schedule'
filename = 'family-access-category-rules.yaml'
target = "/var/run/family-access/#{filename}"
link = "/etc/openclash/#{filename}"
anchor = "RULE-SET,#{handle},REJECT"
provider = { 'type' => 'file', 'behavior' => 'classical', 'format' => 'yaml', 'path' => "./#{filename}" }

config = YAML.respond_to?(:unsafe_load_file) ? YAML.unsafe_load_file(config_file) : YAML.load_file(config_file)
raise 'OpenClash YAML needs a rules list' unless config.is_a?(Hash) && config['rules'].is_a?(Array)
providers = config['rule-providers'] ||= {}
raise "OpenClash rule provider already exists: #{handle}" if providers.key?(handle) && providers[handle] != provider

FileUtils.mkdir_p(File.dirname(target), mode: 0o700)
begin
  File.open(target, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write("payload: []\n") }
rescue Errno::EEXIST
  # The running plugin owns the file contents.
end
begin
  File.symlink(target, link)
rescue Errno::EEXIST
  raise "OpenClash rule file already exists: #{link}" unless File.symlink?(link) && File.readlink(link) == target
end

providers[handle] = provider
config['rules'].delete(anchor)
config['rules'].unshift(anchor)
Tempfile.create('.family-access-', File.dirname(config_file)) do |file|
  file.chmod(File.stat(config_file).mode & 0o777)
  file.write(YAML.dump(config))
  file.close
  File.rename(file.path, config_file)
end
