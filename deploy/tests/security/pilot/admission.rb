# Both init and service containers need a profile for their own mount namespace.
require 'open3'
require 'yaml'

root = File.expand_path('../../../helm', __dir__)
database = File.join(root, 'rsim-database')
profiles = [
  ['primary', database, 'pilot-db', 'live'],
  ['service', File.join(root, 'rsim'), 'pilot-app', 'application']
]

assertions = 0
check = lambda do |condition, label|
  raise "admission render failed at #{label}" unless condition
  assertions += 1
end

profiles.each do |name, chart, namespace, values|
  base = ['helm', 'template', name, chart, '-n', namespace,
          '-f', File.join(database, 'ci', "#{values}.yaml")]
  [nil, 1, 120, 0, 121, '1.5'].each do |wait|
    flags = wait ? ['--set', "admissionWaitSeconds=#{wait}"] : []
    out, err, status = Open3.capture3(*base, *flags)
    if wait && ![1, 120].include?(wait)
      check.call(!status.success? && out.empty? && err.include?('admissionWaitSeconds'), 'bound')
      next
    end
    check.call(status.success?, err)
    docs = out.split(/^---\s*$/).map { |doc| YAML.safe_load(doc) }.compact
    services = docs.select { |doc| doc['kind'] == 'Deployment' }
    check.call(!services.empty?, 'deployment')
    services.each do |service|
      pod = service.dig('spec', 'template', 'spec')
      [['initContainers', 'preflight'], ['containers', 'run']].each do |field, phase|
        container = pod.fetch(field).first
        check.call(container.fetch('args').first == phase, 'phase')
        env = container.fetch('env').select { |v| v.fetch('name') == 'RSIM_ADMISSION_WAIT_SECONDS' }
        check.call(env.map { |v| v.fetch('value') } == (wait ? [wait.to_s] : []), 'wait')
        %w[profile proof].each do |file|
          entries = container.fetch('volumeMounts').select { |v| v.fetch('name') == file }
          check.call(entries.length == 1 && entries.first.fetch('readOnly'), 'private read-only bind')
          check.call(entries.first['subPath'] == (wait ? phase : nil), 'profile and socket path')
        end
      end
    end
  end
end

puts "pilot admission render passed #{assertions} assertions"
