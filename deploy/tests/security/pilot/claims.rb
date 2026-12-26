# Account for every private claim on the pilot reader and its two independent receivers.
require 'open3'
require 'yaml'

chart = File.expand_path('../../../helm/rsim', __dir__)
values = File.expand_path('../../../helm/rsim-database/ci/application.yaml', __dir__)
seen = 0
{
  'api' => %w[profile proof db control keys tls store copy],
  'audit' => %w[profile proof db control],
  'backup' => %w[profile proof db control store archive copy keys]
}.each do |role, expected|
  raw, error, status = Open3.capture3('helm', 'template', 'reader', chart, '-f', values,
                                     '--set', "pilot=true,operation=#{role},networkPolicy=platform")
  raise error unless status.success?
  docs = raw.split(/^---\s*$/).map { |doc| YAML.safe_load(doc) }.compact
  workloads = docs.select { |item| %w[Deployment Job].include?(item['kind']) }
  raise 'unexpected role' unless workloads.size == 1
  spec = workloads.first.fetch('spec').fetch('template').fetch('spec')
  volumes = spec.fetch('volumes').reject { |item| item['name'] == 'tmp' }
  raise 'unexpected claim' unless volumes.map { |item| item['name'] }.sort == expected.sort
  seen += 2
  %w[initContainers containers].each do |kind|
    list = spec.fetch(kind)
    raise 'container count' unless list.size == 1
    mounts = list.first.fetch('volumeMounts').reject { |m| m['name'] == 'tmp' }
    raise 'unapproved mount' unless mounts.map { |m| m['name'] }.sort == expected.sort
    seen += 2
    mounts.each do |m|
      writable = kind == 'containers' && [%w[api copy], %w[backup archive]].include?([role, m['name']])
      raise 'access mode' unless m.fetch('readOnly') == !writable
      seen += 1
    end
  end
end
puts "pilot claim checks passed (#{seen})"
