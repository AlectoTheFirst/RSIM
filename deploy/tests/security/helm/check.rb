# Run with Ruby and Helm. All input is synthetic and all renders stay in memory.
require 'open3'
require 'yaml'

CHART = File.expand_path('../../../helm/rsim', __dir__)
COMPONENT = 'app.kubernetes.io/component'
PILOT = '/usr/local/bin/rsim-pilot'
PROFILE = '/etc/rsim/profile.json'
ROLES = {
  'api' => %w[db control keys seal tls store],
  'collector' => %w[db control keys device store fence],
  'audit' => %w[db control delivery],
  'webhook' => %w[db control webhook tls],
  'migrator' => %w[db],
  'grant-admin' => %w[db control],
  'git' => %w[db control git],
  'backup' => %w[db control seal signing store archive],
  'prune' => %w[db control store fence],
  'rotation' => %w[db control keys registry store fence],
  'demo-seed' => %w[db control keys store fence],
  'key-release' => %w[keys approval archive handoff],
  'restore' => %w[db store fence handoff],
  'verify-api' => %w[db control keys tls store],
  'verifier' => %w[client],
  'converter' => %w[db control legacy keys store fence source]
}.freeze
WRITERS = %w[collector rotation prune demo-seed restore converter].freeze
SERVERS = %w[api collector audit webhook verify-api].freeze
LISTENERS = %w[api webhook verify-api].freeze
BASE = File.join(CHART, 'ci', 'rsim-values.yaml')
DEMO = File.join(CHART, 'ci', 'rsim-demo-values.yaml')
RECOVERY = File.join(__dir__, 'recovery.yaml')
CONVERSION = File.join(__dir__, 'conversion.yaml')

def check(condition, message)
  raise "#{@case} failed at #{message}" unless condition
  @count += 1
end

def run_case(name)
  @case = name
  @count = 0
  yield
  puts "#{name} assertions=#{@count}"
end

def render(release, file, flags = [])
  opts = ['-f', file] + flags.flat_map { |kv| ['--set', kv] }
  out, err, status = Open3.capture3('helm', 'lint', '--strict', CHART, *opts)
  check(status.success?, out + err)
  out, err, status = Open3.capture3('helm', 'template', release, CHART, *opts)
  check(status.success?, err)
  check(!out.match?(/RSIM_SECRET_KEY|secretKeyRef|imagePullSecrets|envFrom|hostPath|postgres-password|helm.sh\/hook/), 'ambient access')
  out.split(/^---\s*$/).map { |doc| YAML.safe_load(doc) }.compact
end

def denied(file, key, *flags)
  opts = flags.flat_map { |kv| ['--set', kv] }
  out, err, status = Open3.capture3('helm', 'template', 'refusal', CHART, '-f', file, *opts)
  check(!status.success? && out.empty? && err.include?(key), "unexpected result for #{key} #{err}")
end

def by_role(docs, kind)
  rows = docs.select { |obj| obj['kind'] == kind }
  check(rows.map { |r| r.dig('metadata', 'labels', COMPONENT) }.uniq.size == rows.size, "duplicate #{kind}")
  rows.to_h { |row| [row.dig('metadata', 'labels', COMPONENT), row] }
end

def check_env(role, env, input)
  check(env.fetch('RSIM_WRITER_EPOCH') == input.dig('storage', 'writerEpoch').to_s, 'epoch')
  input['evidence'].each do |key, value|
    check(env["RSIM_EVIDENCE_#{key.upcase}"] == value, "#{key} evidence")
  end
  check(env['PGPASSFILE'] == (role == 'backup' ? '/run/rsim/db/dump.pgpass' : nil), 'dump login')
  db = input['database']
  if ROLES.fetch(role).include?('db')
    login = { 'demo-seed' => 'collector', 'verify-api' => 'api' }.fetch(role, role.tr('-', '_'))
    check(env['RSIM_INVENTORY_URL'] == "postgresql://rsim_#{login}@#{db['host']}:5432/#{db['name']}?sslmode=require", 'TLS endpoint')
    check(env['RSIM_INVENTORY_PASSWORD_FILE'] == '/run/rsim/db/password', 'login file')
    check(env['RSIM_INVENTORY_CA_FILE'] == '/run/rsim/db/ca.pem', 'CA path')
  else
    check(!env.keys.any? { |key| key.start_with?('RSIM_INVENTORY') }, 'database isolation')
  end
end

def check_policy(role, policy, labels, input)
  check(policy.dig('podSelector', 'matchLabels') == labels, 'policy selector')
  check(policy['policyTypes'].sort == %w[Egress Ingress], 'policy directions')
  ingress = policy['ingress']
  check(ingress.size == (LISTENERS.include?(role) ? 1 : 0), 'ingress count')
  if role == 'verify-api'
    check(ingress[0]['from'] == [{ 'podSelector' => { 'matchLabels' => labels.merge(COMPONENT => 'verifier') } }], 'isolated ingress')
  elsif LISTENERS.include?(role)
    peer = input.fetch(role == 'api' ? 'apiProxy' : 'callbackProxy')
    check(ingress[0]['from'] == [{ 'ipBlock' => { 'cidr' => "#{peer}/32" } }], 'ingress address')
  end
  if role == 'verifier'
    expected = [{ 'to' => [{ 'podSelector' => { 'matchLabels' => labels.merge(COMPONENT => 'verify-api') } }],
                  'ports' => [{ 'port' => 8787, 'protocol' => 'TCP' }] }]
  else
    links = []
    links << input['database'].merge('port' => 5432) if ROLES[role].include?('db')
    links << input['authority'] if ROLES[role].include?('control')
    links << input[role] if %w[audit git].include?(role)
    links << input['legacy'] if role == 'converter'
    links.concat(input['devices']) if role == 'collector'
    expected = links.map do |dest|
      { 'to' => [{ 'ipBlock' => { 'cidr' => "#{dest.fetch('address')}/32" } }],
        'ports' => [{ 'port' => dest.fetch('port'), 'protocol' => 'TCP' }] }
    end
  end
  check(policy['egress'] == expected, "#{role} egress")
end

def check_pod(role, body, input)
  pod = body.fetch('spec')
  sec = pod.fetch('securityContext')
  check(!pod['hostNetwork'] && !pod['hostIPC'] && !pod['hostPID'], 'host namespaces')
  check(pod['automountServiceAccountToken'] == false && pod['enableServiceLinks'] == false, 'service access')
  check(sec['runAsNonRoot'] && sec['runAsUser'] > 0 && sec.dig('seccompProfile', 'type') == 'RuntimeDefault', 'pod security')
  check(pod.dig('nodeSelector', 'kubernetes.io/hostname') == input.dig('storage', 'node'), 'node placement')
  check(pod['dnsPolicy'] == 'None' && pod.dig('dnsConfig', 'nameservers') == ['127.0.0.1'], 'fixed hosts')
  check(pod['initContainers'].size == 1 && pod['containers'].size == 1, 'one role per pod')
  volumes = pod['volumes'].to_h { |vol| [vol['name'], vol] }
  expected = (ROLES.fetch(role) + %w[profile proof tmp]).sort
  check(volumes.keys.sort == expected, "#{role} volumes")
  check(volumes['tmp']['emptyDir'] == { 'medium' => 'Memory', 'sizeLimit' => '32Mi' }, 'scratch')
  site = "#{input['installation']}-#{input['zone']}"
  [pod['initContainers'][0], pod['containers'][0]].each_with_index do |container, index|
    mode = index.zero? ? 'preflight' : 'run'
    check(container['command'] == [PILOT] && container['args'] == [mode, '--role', role, '--profile', PROFILE], 'launcher')
    check(container['image'] == input['images'].fetch(role), 'pinned image')
    check(container['securityContext'] == { 'capabilities' => { 'drop' => ['ALL'] },
          'readOnlyRootFilesystem' => true, 'allowPrivilegeEscalation' => false }, 'container security')
    check_env(role, container.fetch('env').to_h { |item| [item['name'], item['value']] }, input)
    if mode == 'run' && SERVERS.include?(role)
      check(container.dig('readinessProbe', 'exec', 'command') == [PILOT, 'ready', '--role', role, '--profile', PROFILE], 'readiness')
    end
    mounts = container.fetch('volumeMounts')
    check(mounts.map { |m| m['name'] }.sort == expected, 'mount list')
    mounts.each do |mount|
      name = mount.fetch('name')
      next if name == 'tmp'
      scope = %w[fence archive].include?(name) ? site : "#{site}-#{role}"
      pvc = volumes.fetch(name).fetch('persistentVolumeClaim')
      writable = (WRITERS.include?(role) && %w[store fence].include?(name)) ||
                 (role == 'backup' && name == 'archive')
      path = case name
             when 'profile' then '/etc/rsim'
             when 'source' then '/var/lib/rsim/legacy'
             when 'archive', 'store', 'fence' then "/var/lib/rsim/#{name}"
             else "/run/rsim/#{name}"
             end
      check(mount['mountPath'] == path, 'mount destination')
      check(pvc['claimName'] == "#{scope}-#{name}", 'role or fenced claim')
      check(pvc['readOnly'] == !writable && mount['readOnly'] == (index.zero? || !writable), 'mount privileges')
    end
  end
  sec['runAsUser']
end

def exercise(release, file, roles, flags = [], overrides = {})
  docs = render(release, file, flags)
  input = YAML.safe_load(File.read(file)).merge(overrides)
  check(docs.all? { |doc| %w[ServiceAccount Service NetworkPolicy Deployment Job].include?(doc['kind']) }, 'resource type')
  accounts = by_role(docs, 'ServiceAccount')
  policies = by_role(docs, 'NetworkPolicy')
  services = by_role(docs, 'Service')
  jobs = by_role(docs, 'Job')
  deployments = by_role(docs, 'Deployment')
  check(accounts.keys.sort == roles.sort && accounts.values.all? { |sa| sa['automountServiceAccountToken'] == false }, 'accounts')
  check(jobs.keys.sort == (roles - SERVERS).sort, 'one-shot jobs')
  check(deployments.keys.sort == (roles & SERVERS).sort, 'standing workloads')
  check(services.keys.sort == (roles & LISTENERS).sort, 'listeners')
  check(policies.size == roles.size + 1, 'policy count')
  base = policies.fetch(nil).fetch('spec')
  check(base['ingress'] == [] && base['egress'] == [] && base['policyTypes'].sort == %w[Egress Ingress], 'default deny')
  uids = roles.map do |role|
    spec = (jobs[role] || deployments.fetch(role)).fetch('spec')
    body = spec['template']
    labels = body.dig('metadata', 'labels')
    check(body.dig('spec', 'serviceAccountName') == accounts[role]['metadata']['name'], 'dedicated account')
    check(base['podSelector']['matchLabels'].all? { |k, v| labels[k] == v }, 'default selector')
    if jobs[role]
      check(spec['backoffLimit'].zero? && spec['activeDeadlineSeconds'].positive? && spec['parallelism'] == 1 &&
            body.dig('spec', 'restartPolicy') == 'Never', 'job restart')
    else
      check(spec['replicas'] == 1 && spec.dig('strategy', 'type') == 'Recreate', 'exclusive deployment')
    end
    if services[role]
      service = services[role]['spec']
      check(service['type'] == 'ClusterIP' && service['selector'] == labels &&
            service.dig('ports', 0, 'targetPort') == 'https', 'TLS service')
    end
    check_policy(role, policies.fetch(role).fetch('spec'), labels, input)
    check_pod(role, body, input)
  end
  check(uids.uniq.size == roles.size, 'separate UIDs')
  check((roles & WRITERS).size <= 1, 'writer count')
end

run_case('E01 E05 E14 profiles') do
  exercise('rsim', BASE, %w[api audit collector])
  exercise('rsim-dev', File.join(CHART, 'ci', 'rsim-dev-values.yaml'), %w[api audit collector])
  exercise('rsim-demo', DEMO, %w[api audit])
  exercise('empty', BASE, %w[api audit], ['collector=false'])
  exercise('callbacks', BASE, %w[api audit webhook], ['collector=false', 'webhook=true', 'callbackProxy=192.0.2.14'],
           'callbackProxy' => '192.0.2.14')
end

run_case('E01 E05 E14 maintenance') do
  %w[migrator grant-admin backup rotation prune].each do |role|
    exercise(role, BASE, [role], ["operation=#{role}", 'collector=false'])
  end
  exercise('seed', DEMO, ['demo-seed'], ['operation=demo-seed'])
  exercise('sync', BASE, ['git'], ['operation=git', 'git.host=git.example.invalid', 'git.address=192.0.2.17', 'git.port=443'],
           'git' => { 'address' => '192.0.2.17', 'port' => 443 })
  exercise('convert', CONVERSION, ['converter'])
end

run_case('E05 E14 isolation') do
  exercise('verify', RECOVERY, %w[verify-api verifier])
  %w[restore key-release].each { |role| exercise(role, RECOVERY, [role], ["operation=#{role}"]) }
end

run_case('E01 E05 E14 refusals') do
  denied(BASE, 'postgres', 'postgres.enabled=true')
  denied(BASE, 'database', 'database=null')
  denied(BASE, 'host', 'database.host=user@db.example.invalid')
  denied(BASE, 'encryption', 'database.encryption=none')
  denied(BASE, 'major', 'database.major=16')
  denied(BASE, 'author', 'authority=null')
  denied(BASE, 'secrets', 'secrets.existingSecret=shared')
  denied(BASE, 'envSecret', 'envSecret=shared')
  denied(BASE, 'images', 'images.api=registry.example.invalid/rsim:latest')
  denied(BASE, 'Pin the api image', "images.api=registry.example.invalid/rsim@sha256:#{'0' * 64}")
  denied(BASE, 'fencing', 'storage.fencing=ReadWriteOnce')
  denied(BASE, 'writerEpoch', 'storage.writerEpoch=0')
  denied(BASE, 'node', 'storage.node=null')
  %w[network admission database storage deployment].each { |key| denied(BASE, key, "evidence.#{key}=null") }
  denied(BASE, 'collector before maintenance', 'operation=rotation')
  denied(BASE, 'device cannot share', 'devices[0].address=192.0.2.10', 'devices[0].port=22')
  denied(BASE, 'address', 'devices[0].address=0.0.0.0/0', 'devices[0].port=22')
  denied(BASE, 'apiProxy', 'apiProxy=169.254.1.1')
  denied(BASE, 'separate address', 'authority.address=192.0.2.10')
  denied(BASE, 'demo profile', 'operation=demo-seed')
  denied(DEMO, 'demo profile', 'collector=true')
  denied(RECOVERY, 'isolated zone', 'collector=true')
  denied(RECOVERY, 'isolation zone', 'operation=serve')
  denied(RECOVERY, 'verifyService', 'verifyService=null')
  denied(BASE, 'isolation zone', 'operation=key-release')
end
