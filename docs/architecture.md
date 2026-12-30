# Architecture

KubeProof's first release is a local, read-only static analyzer. It never discovers or contacts a cluster.

## Data flow

```text
filesystem collector
        |
        v
normalized resources + source evidence
        |
        v
version-aware and policy analyzers
        |
        v
deterministically sorted findings
        |
        v
text or JSON renderer
```

The packages intentionally separate these stages:

- `internal/manifest` recursively collects YAML, decodes multi-document streams, expands Kubernetes `List` objects and typed lists, and records file/document/item evidence.
- `internal/model` defines the normalized resource, finding, severity, summary, and report contracts.
- `internal/analyze` runs checks over normalized resources without filesystem or output concerns.
- `internal/report` builds stable evidence summaries and renders text or schema-versioned JSON.
- `internal/cli` owns command parsing, output destinations, and CI exit codes.

## Determinism

Input paths are sorted, source paths use slash separators, findings use an explicit severity and source ordering, resource inventories are rendered in key order, and JSON uses a stable schema. The generated finding IDs reflect the final sorted order.

## Extension seams

A future live-cluster collector can produce the same `model.Resource` values while attaching collector metadata to a versioned evidence envelope. It should remain opt-in and use least-privilege credentials.

Distribution adapters for k3s and OpenShift should enrich capability and API-lifecycle context before analysis. They must not silently reinterpret upstream Kubernetes semantics. Checks requiring discovery, admission configuration, operator state, or runtime telemetry should declare those evidence requirements instead of producing static-analysis certainty.

## Trust boundary

YAML input is untrusted. Collection returns location-rich errors rather than skipping malformed documents. The current process does not execute templates, invoke plugins, load remote schemas, or follow symbolic links to directories. Links to manifest files are read. Text from manifests is escaped before it is printed, and a report written with `--output` replaces a symbolic link instead of following it.
