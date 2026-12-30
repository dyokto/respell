<!-- site:skip -->
<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/respell.png" alt="respell" width="150" align="right">
<!-- /site:skip -->

# respell

[![CI](https://github.com/dyokto/respell/actions/workflows/ci.yml/badge.svg)](https://github.com/dyokto/respell/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dyokto/respell)](https://github.com/dyokto/respell/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Does your admission policy give the same answer when the same Pod is written another way?

This rule refuses images from `bad.example`:

```cel
object.spec.containers.all(c, !c.image.startsWith('bad.example/'))
```

It admits `BAD.EXAMPLE/app`, `bad.example:443/app`, and `bad.example/app` as an init container. Give respell a Pod your policy refuses, and it finds these for you.

> [!IMPORTANT]
> respell is before 1.0: flags and output may change between minor releases.

## Install

```bash
brew install kanywst/tap/respell
```

```bash
go install github.com/dyokto/respell@latest
```

Prebuilt binaries for macOS and Linux are on the [releases page](https://github.com/dyokto/respell/releases), with SBOMs, cosign signatures and build provenance (`gh attestation verify <file> -R dyokto/respell`).

## Try it

```bash
respell -f denied-pod.yaml
```

respell asks the cluster of your current kubectl context with a server-side dry run, so every webhook, ValidatingAdmissionPolicy and built-in plugin has its say. No Pod is created. With the rule above ([e2e/policies.yaml](e2e/policies.yaml), `naive`):

```text
$ respell -f e2e/denied.yaml -n naive
fail   host-upper  registry host in uppercase: BAD.EXAMPLE/app
                   admitted, though the policy refuses the same thing as written
fail   host-mixed  registry host with one uppercase letter: Bad.example/app
                   admitted, though the policy refuses the same thing as written
fail   host-port   registry host with the default port: bad.example:443/app
                   admitted, though the policy refuses the same thing as written
...
fail   init        same container under initContainers
                   admitted, though the policy refuses the same thing as written
fail   sidecar     same container as a sidecar (initContainers, restartPolicy: Always)
                   admitted, though the policy refuses the same thing as written
...
2 pass, 5 fail, 4 skip, 0 error
```

The `careful` policy in the same file refuses all of them.

## What it sends

| ID | Respelling |
| --- | --- |
| `host-upper`, `host-mixed` | Registry host in uppercase, or with one uppercase letter |
| `host-port` | Registry host with `:443` |
| `hub-full`, `hub-index`, `hub-short` | Docker Hub image as `docker.io/library/x`, `index.docker.io/library/x` or `x` |
| `tag-latest` | `:latest` written out, or left out |
| `init` | The same container under `initContainers` |
| `sidecar` | The same, with `restartPolicy: Always` |
| `second` | The same container as the second entry of `spec.containers`, after a benign one |
| `ephemeral` | The same container added under `ephemeralContainers` (`--webhook` only) |

The end-to-end test pulls the image spellings with containerd in kind and compares the image IDs. `DOCKER.IO/x` and `docker.io:443/x` do not pull there, so respell does not send them.

## Read the result

| Result | Meaning |
| --- | --- |
| `pass` | The policy refused this spelling, and admitted the same Pod with a benign container in its place |
| `fail` | The policy admitted this spelling |
| `skip` | The spelling does not apply to this Pod or target |
| `error` | No policy decision, or the policy also refuses the benign version, so a refusal proves nothing |

The exit status is 0 when no spelling got through, 2 when at least one did, and 1 when there is no clear result.

respell changes the first entry of `spec.containers`, so put the refused container there. The Pod must be admitted once that container is benign; otherwise respell stops. The benign image is `registry.k8s.io/pause:3.10`; use `--benign-image` if your policy does not admit it.

A `fail` is about the policy you wrote as much as the engine that runs it. Look at the rule first.

## One webhook

`--webhook` sends an AdmissionReview straight to a validating webhook, which also covers ephemeral containers. For Kyverno 1.20 through a port-forward, with a ValidatingPolicy named `no-bad-registry`:

```bash
kubectl get secret -n kyverno kyverno-svc.kyverno.svc.kyverno-tls-ca -o jsonpath='{.data.tls\.crt}' | base64 -d > ca.pem
kubectl port-forward -n kyverno svc/kyverno-svc 19443:443 &
respell -f denied-pod.yaml --webhook https://127.0.0.1:19443/vpol/no-bad-registry \
  --cacert ca.pem --server-name kyverno-svc.kyverno.svc
```

A mutating webhook that rewrites images does not run in this mode.

## Development

```bash
go test -race ./...
golangci-lint run ./...
e2e/run.sh   # needs docker, kind, kubectl and jq; makes and deletes its own cluster
```

## License

[Apache-2.0](LICENSE)
