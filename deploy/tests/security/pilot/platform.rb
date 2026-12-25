# The platform can own network policy without changing the application identities.
require 'open3'
require 'yaml'

charts = File.expand_path('../../../helm', __dir__)
checks = 0
check = lambda do |ok, label|
  raise "platform ownership failed at #{label}" unless ok
  checks += 1
end

[%w[primary rsim-database live], %w[service rsim application]].each do |release, chart, fixture|
  values = YAML.safe_load(File.read(File.join(charts, 'rsim-database', 'ci', "#{fixture}.yaml")))
  values['networkPolicy'] = 'platform'
  values['evidence'].delete('network')
  %w[applicationNamespace authorityAddress apiProxy].each { |key| values.delete(key) }
  out, err, status = Open3.capture3('helm', 'template', release, File.join(charts, chart),
                                     '-f', '-', stdin_data: YAML.dump(values))
  check.call(status.success?, err)
  docs = out.split(/^---\s*$/).map { |doc| YAML.safe_load(doc) }.compact
  check.call(docs.none? { |d| d['kind'] == 'NetworkPolicy' }, 'platform policy')
  check.call(docs.one? { |d| d['kind'] == 'Service' }, 'service')
  check.call(!out.include?('RSIM_EVIDENCE_NETWORK'), 'no platform proof')
  check.call(out.include?('RSIM_EVIDENCE_STORAGE') && out.include?('RSIM_EVIDENCE_ADMISSION'), 'identity pins')
  if chart == 'rsim-database'
    check.call(out.include?('scram-sha-256 clientcert=verify-full'), 'login factors')
  else
    check.call(out.include?('RSIM_INVENTORY_CLIENT_AUTH'), 'client identity')
  end
end
puts "E05 platform policy ownership, #{checks} assertions"
