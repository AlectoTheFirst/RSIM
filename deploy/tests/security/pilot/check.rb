# Render the isolated pilot jobs with synthetic endpoints and no cluster access.
require 'open3'
require 'yaml'

CHART = File.expand_path('../../../helm/rsim', __dir__)
LIVE = File.join(CHART, 'ci', 'rsim-demo-values.yaml')
RECOVERY = File.expand_path('../helm/recovery.yaml', __dir__)
COMPONENT = 'app.kubernetes.io/component'
@checks = 0

def check(ok, label)
  raise "pilot render failed at #{label}" unless ok
  @checks += 1
end

def render(file, operation, *flags, denied: nil)
  out, err, status = Open3.capture3('helm', 'template', 'fixture', CHART, '-f', file,
                                    '--set', "pilot=true,operation=#{operation}", *flags)
  if denied
    check(!status.success? && out.empty? && err.include?(denied), denied)
    return
  end
  check(status.success?, err)
  out.split(/^---\s*$/).map { |doc| YAML.safe_load(doc) }.compact
end

def resource(docs, kind, role)
  rows = docs.select { |obj| obj['kind'] == kind && obj.dig('metadata', 'labels', COMPONENT) == role }
  check(rows.length == 1, "#{role} #{kind}")
  rows.first.fetch('spec')
end

def job(docs, role)
  spec = resource(docs, 'Job', role)
  pod = spec.dig('template', 'spec')
  check(spec['backoffLimit'] == 0 && pod['restartPolicy'] == 'Never', "#{role} one attempt")
  pod.fetch('containers').first
end

def mount(container, name, read_only)
  volume = container.fetch('volumeMounts').find { |v| v['name'] == name }
  check(volume && volume['readOnly'] == read_only, "#{name} access")
end

def database_only(docs, role, address)
  egress = resource(docs, 'NetworkPolicy', role).fetch('egress')
  check(egress == [{ 'to' => [{ 'ipBlock' => { 'cidr' => "#{address}/32" } }],
                      'ports' => [{ 'port' => 5432, 'protocol' => 'TCP' }] }], "#{role} database only")
end

verify = render(RECOVERY, 'verify')
check(verify.none? { |obj| obj['kind'] == 'Deployment' }, 'no recurring verifier or reader')
reader = job(verify, 'verify-api')
check(reader.dig('readinessProbe', 'exec', 'command', 1) == 'ready', 'reader readiness')
check(reader.dig('ports', 0, 'containerPort') == 8787, 'reader port')
check(resource(verify, 'Service', 'verify-api')['clusterIP'] == '192.0.2.90', 'private address')
database_only(verify, 'verify-api', '192.0.2.40')
mount(reader, 'store', true)
mount(job(verify, 'verifier'), 'client', true)
outbound = resource(verify, 'NetworkPolicy', 'verifier').fetch('egress')
check(outbound.size == 1 && outbound.first['to'].size == 1 &&
      outbound.dig(0, 'to', 0, 'podSelector', 'matchLabels', COMPONENT) == 'verify-api' &&
      outbound.first['ports'] == [{ 'port' => 8787, 'protocol' => 'TCP' }], 'reader only')

mount(job(render(RECOVERY, 'key-release'), 'key-release'), 'handoff', false)
mount(job(render(RECOVERY, 'restore'), 'restore'), 'handoff', true)
mount(job(render(LIVE, 'backup'), 'backup'), 'copy', true)
api = resource(render(LIVE, 'serve'), 'Deployment', 'api')
mount(api.dig('template', 'spec', 'containers', 0), 'copy', false)
image = YAML.safe_load(File.read(File.join(CHART, 'ci', 'rsim-dev-values.yaml'))).dig('images', 'collector')
render(LIVE, 'collect', denied: 'demo profile cannot contact live targets')
collect = render(LIVE, 'collect', '--set', 'profile=development', '--set-string', "images.collector=#{image}")
worker = job(collect, 'collector')
mount(worker, 'device', true)
mount(worker, 'store', false)
database_only(collect, 'collector', '192.0.2.30')
render(LIVE, 'collect', '--set', 'pilot=false', denied: 'installed or pilot profile')
render(LIVE, 'collect', '--set', 'devices[0].address=192.0.2.55,devices[0].port=22',
       denied: 'recorded device replies')
puts "E02 E09 E13 isolated pilot render, #{@checks} assertions"
