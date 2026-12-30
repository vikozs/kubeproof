# KubeProof

KubeProof is an open-source local CLI for deterministic static assurance of Kubernetes, k3s, and OpenShift manifests. It scans YAML files without cluster credentials, explains upgrade and configuration risks, and emits text or JSON suitable for CI evidence.

## Install

With Go 1.24 or newer:

```sh
go install github.com/vikozs/kubeproof/cmd/kubeproof@latest
```

Tagged releases provide Linux, macOS, and Windows archives.

## Use

Scan a file or directory against a target Kubernetes version:

```sh
kubeproof scan ./manifests --target 1.30
```

Write deterministic JSON and fail CI on high or critical findings:

```sh
kubeproof scan ./manifests \
  --target 1.30 \
  --format json \
  --output kubeproof-report.json \
  --severity low \
  --fail-on high
```

`--fail-on off` disables the finding exit, while scan and usage errors still exit with code 2.

A directory is scanned recursively for `.yaml` and `.yml` files. Symbolic links to files are read, links to directories inside it are not followed, and a broken link to a manifest is an error. `--output` refuses to overwrite a scanned manifest.

| Exit code | Meaning |
| --- | --- |
| `0` | Scan completed and the fail threshold was not reached |
| `1` | At least one finding reached `--fail-on` |
| `2` | Invalid usage, unreadable input, malformed YAML, or output error |

## Checks

The first release checks:

- Kubernetes APIs removed or deprecated for the selected target version, following the [migration guide](https://kubernetes.io/docs/reference/using-api/deprecation-guide/) for removals from 1.16 to 1.32. The suggested replacement is one that the target serves. Other APIs, including those of add-ons and custom resources, are not judged.
- Missing manifest identity and key pod-template fields
- Mutable `latest` or untagged images
- Missing CPU and memory requests or limits
- Missing readiness or liveness probes on controller-managed workloads
- Privileged containers and host namespace sharing
- The same image, resource and privilege checks for init and ephemeral containers, where they apply
- `hostPath` volumes
- Broad RBAC wildcard rules
- CRD versions, storage selection, served flags, and structural OpenAPI schemas

Reports include the exact source file, YAML document, optional `List` item, resource reference, severity, and remediation.

## Scope

KubeProof v1 performs static manifest analysis only. It does not contact a cluster, evaluate rendered Helm or Kustomize output automatically, reproduce admission behavior, inspect installed operators, or prove runtime readiness. Scan the final rendered YAML when using a templating tool.

The package boundaries allow future opt-in live collectors and k3s/OpenShift capability adapters without coupling cluster access to the local analyzer. See [the architecture notes](docs/architecture.md).

## Development

```sh
go test ./...
go vet ./...
go build ./cmd/kubeproof
```

Representative fixtures live in `testdata/`. The website lives in `web/`.

## Website deployment

Cloudflare Pages settings for `kubeproof.kosir.info`:

| Setting | Value |
| --- | --- |
| Production branch | `main` |
| Root directory | `web` |
| Build command | `npm run build` |
| Output directory | `dist` |
| Node version | `22` |

Add `kubeproof.kosir.info` as a Pages custom domain. Create a proxied CNAME named `kubeproof` targeting the actual `<project>.pages.dev` hostname if Cloudflare does not create it automatically. Full instructions are in [docs/cloudflare-pages.md](docs/cloudflare-pages.md).

## Roadmap

- Expand versioned API lifecycle coverage from authoritative release data
- Add SARIF and policy configuration
- Add explicit Helm and Kustomize rendered-input workflows
- Introduce opt-in, least-privilege live evidence collectors
- Add distribution capability adapters without overstating portability

## Community and license

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). KubeProof is licensed under Apache-2.0.
