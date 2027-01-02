# Check the role of each image and reference on the workload that uses it.
def one(stream):
  [stream] | if length == 1 then .[0] else error("expected one resource or container") end;
def named($role): one(.[] | select(.name == $role));
def db:
  any(.env[]?; .valueFrom.secretKeyRef == {name: ($instance + "-db"), key: "postgres-password"});
def data:
  (.volumeMounts | named("data") | .mountPath == "/data");

one(.[] | select(.kind == "Deployment")) .spec.template.spec as $pod |
one(.[] | select(.kind == "StatefulSet")) .spec.template.spec as $postgres |
one(.[] | select(.kind == "Ingress")) .spec as $ingress |
($pod.containers | named("api")) as $api |
($instance == "rsim-demo") as $demo |
(if $demo then $pod.initContainers | named("seed") else $pod.containers | named("collector") end) as $worker |
($api | db and data) and
($postgres.containers | named("postgres") | db) and
($ingress.tls | map(.secretName) == [($instance + "-tls")]) and
($api.image | test("/rsim@sha256:[a-f0-9]{64}$")) and
($worker.image | test("/rsim-collect@sha256:[a-f0-9]{64}$")) and
($worker | data) and
($pod.volumes | named("data") | .persistentVolumeClaim.claimName ==
  (if $instance == "rsim-dev" then "rsim-dev-encrypted" else $instance + "-data" end)) and
if $demo then
  all($pod.containers[]; .name != "collector" and .image != $worker.image) and
  ($worker.args | index(["seed","--demo","/usr/share/rsim/demo-global","--if-empty"]) != null)
else
  ($worker | db) and
  (if $instance == "rsim" then
    ($pod.volumes | named("collect-env") | .secret.secretName == "rsim-collect-env") and
    ($worker.volumeMounts | named("collect-env") | .mountPath == "/run/rsim")
  else true end)
end
