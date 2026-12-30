# Changelog

## [Unreleased]

## [0.1.0] - 2026-12-30

### Checks

- API lifecycle covers all removals of storable kinds in the Kubernetes migration guide from 1.16 to 1.32, and
  suggests a replacement that the target version serves.
- Init and ephemeral containers are checked, and so are `ReplicationController` objects.
- Kinds are matched together with their API group, so a custom resource named `Job` is not read as a batch `Job`.
- `yes`, `on` and similar YAML 1.1 values count as booleans, as they do for `kubectl`.
- `metadata.generateName` is accepted in place of a name.
- Empty CPU and memory values count as missing.
- `/*` in `nonResourceURLs` counts as a wildcard.
- `apiextensions.k8s.io/v1beta1` definitions are checked by the rules of that version. A missing schema there is
  medium, because it is required only after the move to v1.

### Input

- Typed lists such as `ClusterRoleList` and lists inside lists are expanded.
- Symbolic links to manifests are read, and a directory can be given through a link.

### Output

- Text from manifests is escaped in the text report and in error messages.
- A report file is written completely or not at all, replaces a symbolic link instead of following it, and cannot
  overwrite a scanned manifest. Every write error exits with 2.
- `kubeproof version` shows the version of a `go install` build.
