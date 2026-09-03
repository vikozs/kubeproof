# Contributing to KubeProof

KubeProof welcomes focused changes that make manifest assurance more accurate, transparent, and useful.

## Development

Requirements:

- Go 1.24 or newer
- Node.js 22 or newer for the website

Run the CLI checks:

```sh
go test ./...
go vet ./...
go build ./cmd/kubeproof
```

Run the website checks:

```sh
cd web
npm ci
npm test -- --run
npm run build
```

## Pull requests

1. Open an issue for substantial behavior or architecture changes.
2. Add or update fixtures and tests when a rule changes.
3. Keep findings deterministic and include a concrete remediation.
4. Avoid claims that static analysis can prove runtime behavior.
5. Use concise commits and explain user-visible changes in the pull request.

Rules should minimize false confidence. If a check depends on live discovery, admission behavior, or runtime state, it belongs in a future collector rather than the local manifest analyzer.
