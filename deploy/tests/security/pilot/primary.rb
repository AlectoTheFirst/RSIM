# Synthetic values only. Keep both releases and their client selectors in sync.
require 'open3'
require 'yaml'

CHART = File.expand_path('../../../helm/rsim-database', __dir__)
APP = File.expand_path('../rsim', CHART)
@checks = 0

def check(ok, label)
  raise "database chart failed at #{label}" unless ok
  @checks += 1
end

def render(app: false, values: [], refusal: nil)
  name, chart, namespace, file = app ? ['service', APP, 'pilot-app', 'application'] :
                                        ['primary', CHART, 'pilot-db', 'live']
  flags = values.flat_map { |v| ['--set', v] }
  out, err, status = Open3.capture3('helm', 'template', name, chart, '-n', namespace,
                                    '-f', File.join(CHART, 'ci', "#{file}.yaml"), *flags)
  if refusal
    check(!status.success? && out.empty? && err.include?(refusal), refusal)
    return
  end
  check(status.success?, err)
  out.split(/^---\s*$/).map { |doc| YAML.safe_load(doc) }.compact
end

def selects(labels, wanted)
  wanted.fetch('matchLabels').all? { |key, value| labels.fetch(key) == value }
end

docs = render
check(docs.map { |d| d['kind'] }.sort == %w[ConfigMap Deployment NetworkPolicy Service ServiceAccount], 'owned objects')
objects = docs.to_h { |d| [d['kind'], d] }
db = objects.fetch('Deployment').fetch('spec')
check(db['replicas'] == 1 && db['strategy'] == { 'type' => 'Recreate' }, 'exclusive primary')
labels = db.dig('template', 'metadata', 'labels')
pod = db.dig('template', 'spec')
check(pod['automountServiceAccountToken'] == false && !objects['ServiceAccount']['automountServiceAccountToken'], 'no token')
check(pod['securityContext']['runAsUser'] == 999, 'database user')
check(pod['volumes'].count { |v| v['persistentVolumeClaim'] } == 4, 'external claims')
config = objects['ConfigMap']
check(config['immutable'], 'immutable database configuration')
check(config.dig('data', 'postgresql.conf').include?("ssl_ca_file = '/run/rsim/tls/client-ca.pem'"), 'client CA')
hba = config.dig('data', 'pg_hba.conf').lines.map(&:strip)
check(hba[0..1] == ['local all all reject', 'hostnossl all all all reject'] &&
      hba[2] == 'hostssl install_c rsim_api,rsim_audit,rsim_authority,rsim_collector,rsim_migrator all scram-sha-256 clientcert=verify-full' &&
      hba[3..] == ['host all all all reject'], 'exact TLS clients')
%w[initContainers containers].each do |section|
  db_role = pod.fetch(section).first
  check(db_role['command'] == ['/usr/local/bin/rsim-pilot'], 'launcher')
  check(db_role['securityContext']['readOnlyRootFilesystem'] && !db_role['securityContext']['allowPrivilegeEscalation'], 'nonprivileged')
  write = db_role.fetch('volumeMounts').reject { |v| v['readOnly'] }.map { |v| v['name'] }
  check(write == (section == 'containers' ? ['database'] : []), 'write mounts')
end
check(objects['Service'].dig('spec', 'type') == 'ClusterIP', 'private Service')
network = objects.dig('NetworkPolicy', 'spec')
check(network['egress'] == [] && selects(labels, network['podSelector']), 'no outbound connections')
sources = network.dig('ingress', 0, 'from')
check(sources.count { |s| s.key?('ipBlock') } == 1 && sources.last.dig('ipBlock', 'cidr') == '192.0.2.31/32', 'authority')
app = render(app: true)
api = app.find { |d| d['kind'] == 'Deployment' && d.dig('metadata', 'name') == 'service-api' }
api_labels = api.dig('spec', 'template', 'metadata', 'labels')
peers = sources.select { |s| s.key?('podSelector') }
check(peers.count { |s| selects(api_labels, s['podSelector']) } == 1, 'scoped role')
%w[app.kubernetes.io/instance rsim.io/installation rsim.io/zone].each do |key|
  foreign = api_labels.merge(key => 'unapproved')
  check(peers.none? { |s| selects(foreign, s['podSelector']) }, "peer identity #{key}")
end
check(peers.all? { |p| p.dig('namespaceSelector', 'matchLabels', 'kubernetes.io/metadata.name') == 'pilot-app' }, 'client namespace')
env = api.dig('spec', 'template', 'spec', 'containers', 0, 'env')
check(env.any? { |v| v['name'] == 'RSIM_INVENTORY_CLIENT_AUTH' && v['value'] == 'required' }, 'mutual TLS')
egress = app.find { |d| d['kind'] == 'NetworkPolicy' && d.dig('metadata', 'name') == 'service-api' }.dig('spec', 'egress')
peer = egress.dig(0, 'to', 0)
check(egress.size == 1 && egress.first['to'].size == 1 && selects(labels, peer['podSelector']) &&
      peer.dig('namespaceSelector', 'matchLabels', 'kubernetes.io/metadata.name') == 'pilot-db', 'database destination')
render(values: ['zone=recovery'], refusal: 'clients for this zone')
render(values: ['storage.claim=install-c-live-postgres-tls'], refusal: 'distinct data')
render(values: ['storage.claimUID=00000000-0000-0000-0000-000000000000'], refusal: 'UID')
render(values: ['database=all'], refusal: 'explicit database')
render(app: true, values: ['database.host=other.example.invalid'], refusal: 'certificate host')
puts "E01 E05 E14 isolated database templates, #{@checks} assertions"
