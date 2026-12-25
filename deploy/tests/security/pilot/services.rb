# Verify that each pilot service can start without granting the other one.
require 'open3'
require 'yaml'

chart = File.expand_path('../../../helm/rsim', __dir__)
values = File.expand_path('../../../helm/rsim-database/ci/application.yaml', __dir__)
assertions = 0
check = lambda do |condition, label|
  raise "pilot service check failed at #{label}" unless condition
  assertions += 1
end

%w[api audit].each do |role|
  base = ['helm', 'template', "pilot-#{role}", chart, '-n', 'pilot-app', '-f', values,
          '--set', "operation=#{role},admissionWaitSeconds=120"]
  %w[chart platform].each do |provider|
    out, err, status = Open3.capture3(*base, '--set', "networkPolicy=#{provider}")
    check.call(status.success?, err)
    docs = out.split(/^---\s*$/).map { |doc| YAML.safe_load(doc) }.compact
    kinds = %w[Deployment ServiceAccount]
    kinds << 'Service' if role == 'api'
    kinds += %w[NetworkPolicy NetworkPolicy] if provider == 'chart'
    check.call(docs.map { |d| d['kind'] }.sort == kinds.sort, 'one service')
    app = docs.find { |d| d['kind'] == 'Deployment' }
    pod = app.dig('spec', 'template', 'spec')
    check.call(app.dig('spec', 'replicas') == 1 && app.dig('spec', 'strategy', 'type') == 'Recreate',
               'single instance')
    check.call(pod['serviceAccountName'] == docs.find { |d| d['kind'] == 'ServiceAccount' }.dig('metadata', 'name') &&
               pod['automountServiceAccountToken'] == false, 'service identity')
    check.call(pod.dig('securityContext', 'runAsUser') == (role == 'api' ? 65_531 : 65_518), 'role UID')
    check.call(pod['volumes'].all? { |v| v['emptyDir'] ||
                 v.dig('persistentVolumeClaim', 'claimName').start_with?("install-c-live-#{role}-") },
               'separate claims')
    ['initContainers', 'containers'].each do |phase|
      entries = pod.fetch(phase)
      check.call(entries.length == 1 && entries.first['args'][2] == role, 'requested role only')
      vars = entries.first.fetch('env').to_h { |v| [v['name'], v['value']] }
      check.call(vars['RSIM_INVENTORY_CLIENT_AUTH'] == 'required' &&
                 vars['RSIM_INVENTORY_URL'] == "postgresql://rsim_#{role}@primary.pilot-db.svc.cluster.local:5432/install_c?sslmode=require",
                 'role login')
    end
  end
  ['pilot=false', 'collector=true', 'webhook=true', 'zone=recovery'].each do |change|
    out, _, status = Open3.capture3(*base, '--set', change)
    check.call(!status.success? && out.empty?, "refuse #{change}")
  end
  without_proxy = YAML.safe_load(File.read(values))
  without_proxy.delete('apiProxy')
  out, _, status = Open3.capture3(*base.map { |arg| arg == values ? '-' : arg },
                                 stdin_data: YAML.dump(without_proxy))
  check.call(role == 'api' ? !status.success? && out.empty? : status.success?, 'proxy scope')
end

puts "#{assertions} independent pilot service checks passed"
