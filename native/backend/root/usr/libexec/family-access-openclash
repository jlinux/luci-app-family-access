#!/usr/bin/ruby
# Run from OpenClash's custom overwrite hook with the generated YAML path.
require 'yaml'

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

begin
  Dir.mkdir(File.dirname(target), 0o700)
rescue Errno::EEXIST
  raise unless File.directory?(File.dirname(target))
end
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
temporary = File.join(File.dirname(config_file), ".family-access-#{Random.urandom(8).unpack1('H*')}")
File.open(temporary, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
  begin
    file.chmod(File.stat(config_file).mode & 0o777)
    file.write(YAML.dump(config))
    file.close
    File.rename(temporary, config_file)
  ensure
    File.unlink(temporary) if File.exist?(temporary)
  end
end
