#!/usr/bin/env bash
# Runs respell against a kind cluster: a naive and a careful
# ValidatingAdmissionPolicy, and Pod Security Admission at baseline. Compares
# each status with e2e/expect/. Also pulls one image per kind of respelling, to
# hold respell to its claim that they name the same image. The cluster gets a kubeconfig of its own.
set -euo pipefail
cd "$(dirname "$0")/.."

cluster=respell-e2e
work=$(mktemp -d "${TMPDIR:-/tmp}/respell.XXXXXX")
export KUBECONFIG="$work/kubeconfig"
trap 'kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

go build -o "$work/respell" .
kind create cluster --name "$cluster" --wait 120s
kubectl apply -f e2e/policies.yaml

# A new policy takes a moment to be enforced, and Pods need the namespace's
# default service account.
for ns in naive careful; do
  for i in $(seq 60); do
    out=$(kubectl create -n "$ns" --dry-run=server -f e2e/denied.yaml 2>&1) || true
    case $out in *"denied request"*) break ;; esac
    [ "$i" -lt 60 ] || { echo "the $ns policy never took effect: $out"; exit 1; }
    sleep 1
  done
done

failed=0
pull() { # reference: the image ID containerd pulls for it
  docker exec "$cluster-control-plane" crictl pull "$1" 2>&1 | grep -o 'sha256:[0-9a-f]*' || echo "no pull: $1"
}
same() { # reference, respelling
  local a b
  a=$(pull "$1") b=$(pull "$2")
  if [ "$a" != "$b" ]; then
    echo "$2 is not $1: $b, want $a"
    failed=1
    return
  fi
  echo "$2 pulls the same image as $1"
}
same registry.k8s.io/pause:3.9 REGISTRY.K8S.IO/pause:3.9
same registry.k8s.io/pause:3.9 Registry.k8s.io/pause:3.9
same registry.k8s.io/pause:3.9 registry.k8s.io:443/pause:3.9
same busybox docker.io/library/busybox
same busybox index.docker.io/library/busybox
same busybox busybox:latest

check() { # namespace, Pod, exit status
  local status=0
  "$work/respell" -f "$2" -n "$1" --json >"$work/$1.json" || status=$?
  jq -r '.results[] | "\(.id) \(.status)"' "$work/$1.json" >"$work/$1.txt"
  if ! diff -u "e2e/expect/$1.txt" "$work/$1.txt" || [ "$status" != "$3" ]; then
    echo "$1: exit $status, want $3"
    jq -r '.results[] | "\(.id) \(.status): \(.detail)"' "$work/$1.json"
    failed=1
    return
  fi
  echo "$1: as expected (exit $status)"
}
check naive e2e/denied.yaml 2
check careful e2e/denied.yaml 0
check baseline e2e/privileged.yaml 0
exit "$failed"
