{{/* Database identities, file projections and network targets are fixed by role. */}}
{{- define "rsim.grants" -}}
stage:
  uid: 65532
  graph: write
  files: [keys, publisher, registrar]
  targets: []
api:
  uid: 65531
  db: rsim_api
  server: true
  graph: read
  files: [db, control, keys, seal, tls]
  targets: [database, authority]
collector:
  uid: 65532
  db: rsim_collector
  server: true
  graph: write
  files: [db, control, keys, device]
  targets: [database, authority, devices]
audit:
  uid: 65518
  db: rsim_audit
  server: true
  files: [db, control, delivery]
  targets: [database, authority, audit]
webhook:
  uid: 65520
  db: rsim_webhook
  server: true
  files: [db, control, webhook, tls]
  targets: [database, authority]
git:
  uid: 65521
  db: rsim_git
  files: [db, control, git]
  targets: [database, authority, git]
migrator:
  uid: 65522
  db: rsim_migrator
  files: [db]
  targets: [database]
grant-admin:
  uid: 65523
  db: rsim_grant_admin
  files: [db, control]
  targets: [database, authority]
backup:
  uid: 65519
  db: rsim_backup
  graph: read
  archive: write
  files: [db, control, seal, signing]
  targets: [database, authority]
rotation:
  uid: 65530
  db: rsim_rotation
  graph: write
  files: [db, control, keys, registry]
  targets: [database, authority]
prune:
  uid: 65529
  db: rsim_prune
  graph: write
  files: [db, control]
  targets: [database, authority]
demo-seed:
  uid: 65528
  db: rsim_collector
  graph: write
  files: [db, control, keys]
  targets: [database, authority]
key-release:
  uid: 65517
  archive: read
  files: [keys, approval, handoff]
  targets: []
restore:
  uid: 65527
  db: rsim_restore
  graph: write
  files: [db, handoff]
  targets: [database]
verify-api:
  uid: 65525
  db: rsim_api
  graph: read
  server: true
  files: [db, control, keys, tls]
  targets: [database, authority]
verifier:
  uid: 65524
  files: [client]
  targets: [verify-api]
converter:
  uid: 65526
  db: rsim_converter
  graph: write
  files: [db, control, legacy, keys]
  targets: [database, authority, legacy]
{{- end -}}
