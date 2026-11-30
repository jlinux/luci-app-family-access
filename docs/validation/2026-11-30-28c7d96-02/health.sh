set -eu
f=/etc/openclash/Home.yaml
controller() {
    ruby -ryaml -e '
      c = YAML.respond_to?(:unsafe_load_file) ? YAML.unsafe_load_file(ARGV[0]) : YAML.load_file(ARGV[0])
      port = Integer(c.fetch("external-controller").split(":").last)
      puts "url = " + "http://127.0.0.1:#{port}#{ARGV[1]}".dump
      secret = c["secret"].to_s
      puts "header = " + ("Authorization: Bearer " + secret).dump unless secret.empty?
    ' "$f" "$1" | curl --noproxy '*' -fsS -m 12 -X "${2:-GET}" -K -
}
proxy_probe() {
    ruby -ryaml -e '
      c = YAML.respond_to?(:unsafe_load_file) ? YAML.unsafe_load_file(ARGV[0]) : YAML.load_file(ARGV[0])
      puts "proxy = " + "http://127.0.0.1:#{Integer(c.fetch("mixed-port"))}".dump
      auth = Array(c["authentication"]).first
      puts "proxy-user = " + auth.dump if auth
      puts "url = " + ARGV[1].dump
    ' "$f" "$2" | curl --noproxy '' -sS -m 12 -K - -o /dev/null -w "$1 http=%{http_code} connect=%{http_connect}\n"
}
mode=${1:-before}
/etc/init.d/openclash status | grep -qx running
/etc/init.d/family-accessd status | grep -qx running
echo 'both_services_running=true'
controller /configs | ruby -ryaml -e 's=YAML.safe_load(STDIN.read); abort unless s["mode"]=="rule"; puts "controller_rule_mode=true"'
if [ "$mode" = after ]; then
  test "$(readlink /etc/openclash/rule_provider/family-access-category-rules.yaml)" = ../family-access-category-rules.yaml
  test -f /etc/openclash/rule_provider/family-access-category-rules.yaml
  echo 'provider_path_resolves=true'
fi
controller /providers/rules | ruby -ryaml -e '
  p = YAML.safe_load(STDIN.read).fetch("providers")["family-access-schedule"]
  if ARGV[0] == "after"
    abort "provider unavailable" unless p && p["behavior"] == "Classical" && p["vehicleType"] == "File" && p["ruleCount"] == 0
    puts "category_provider_loaded=true rule_count=0"
  else
    puts "category_provider_loaded=#{!p.nil?}"
  end
' "$mode"
proxy_probe proxy_domestic https://www.baidu.com/
proxy_probe proxy_external https://www.gstatic.com/generate_204
proxy_probe proxy_bilibili https://www.bilibili.com/
if [ "$mode" = "after" ]; then
  controller /providers/rules/family-access-schedule PUT > /dev/null
  echo 'provider_update_api=true'
  controller /rules | ruby -ryaml -e '
    head = STDIN.read(8192)
    STDIN.read(65536) until STDIN.eof?
    abort "unexpected first rule" unless head.match?(/"rules":\[\{[^}]*"payload":"family-access-schedule"[^}]*"proxy":"REJECT"/)
    puts "category_controller_precedence=true"
  '
fi
