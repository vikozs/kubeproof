package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikozs/kubeproof/internal/version"
)

const clean = `
      image: example/app:1.0
      resources: {requests: {cpu: 1, memory: 1Gi}, limits: {cpu: 1, memory: 1Gi}}`

func scan(t *testing.T, content string, flags ...string) (int, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "in.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return run(append([]string{"scan", path}, flags...)...)
}

func run(args ...string) (int, string) {
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr, version.BuildInfo{})
	return code, stdout.String() + stderr.String()
}

func TestRules(t *testing.T) {
	pod := func(extra string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n" + extra + "\n  containers:\n    - name: app" + clean + "\n"
	}
	webhook := func(kind, api string) string {
		return "apiVersion: " + api + "\nkind: " + kind + "\nmetadata: {name: x}\n"
	}
	crd := func(spec string) string {
		return "apiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinition\nmetadata: {name: a.b}\nspec:\n  group: b\n  names: {kind: A, plural: as}\n" + spec
	}
	tests := map[string]struct {
		content, target string
		want, reject    []string
		code            int
	}{
		"init container": {
			content: pod("  initContainers:\n    - {name: setup, image: 'busybox:latest', securityContext: {privileged: true}}"),
			want:    []string{"Init container setup runs privileged", "Init container setup uses a mutable"}, reject: []string{"probes"}, code: 1},
		"ephemeral container": {
			content: pod("  ephemeralContainers:\n    - {name: debug, image: 'busybox:1', securityContext: {privileged: true}}"),
			want:    []string{"Ephemeral container debug runs privileged"}, reject: []string{"container.resources"}, code: 1},
		"clean pod":          {content: pod(""), want: []string{"No findings"}},
		"yes and on":         {content: pod("  hostPID: on\n  hostIPC: yes\n  hostNetwork: off"), want: []string{"host namespaces: hostPID, hostIPC."}, code: 1},
		"generateName":       {content: "apiVersion: batch/v1\nkind: Job\nmetadata: {generateName: migrate-}\nspec: {template: {spec: {containers: [{name: a, image: 'a:latest'}]}}}\n", want: []string{"Job/migrate-<generated>"}, reject: []string{"manifest.name"}},
		"replication":        {content: "apiVersion: v1\nkind: ReplicationController\nmetadata: {name: r}\nspec:\n  template:\n    metadata: {labels: {a: b}}\n    spec: {hostNetwork: true, containers: [{name: a, image: 'a:1', securityContext: {privileged: true}}]}\n", want: []string{"container.privileged", "pod.host-namespace"}, reject: []string{"workload.selector"}, code: 1},
		"job of another API": {content: "apiVersion: batch.volcano.sh/v1alpha1\nkind: Job\nmetadata: {name: v}\nspec: {tasks: []}\n", want: []string{"No findings"}},
		"empty resources":    {content: "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n    - name: a\n      image: a:1\n      resources: {requests: {cpu: 1, memory: 1}, limits: {cpu: , memory: }}\n", want: []string{"missing limits cpu and memory"}, reject: []string{"missing requests"}},
		"non-resource URLs":  {content: "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: r}\nrules: [{nonResourceURLs: ['/*'], verbs: ['*']}]\n", want: []string{"[CRITICAL]", "nonResourceURLs, verbs"}, code: 1},
		"typed list":         {content: "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleList\nitems: [{metadata: {name: r}, rules: [{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]}]\n", want: []string{"ClusterRole/r", "rbac.wildcard"}, reject: []string{"manifest."}, code: 1},
		"nested list":        {content: "kind: List\nitems:\n  - kind: List\n    items: [{apiVersion: v1, kind: Secret, metadata: {name: s}}]\n  - {apiVersion: v1, metadata: {name: x}}\n", want: []string{"Secret: 1", "item=2"}, code: 1},
		"webhook":            {content: webhook("ValidatingWebhookConfiguration", "admissionregistration.k8s.io/v1beta1"), want: []string{"api.removed"}, code: 1},
		"flow v1beta3":       {content: webhook("FlowSchema", "flowcontrol.apiserver.k8s.io/v1beta3"), target: "1.32", want: []string{"api.removed", "to flowcontrol.apiserver.k8s.io/v1 "}, code: 1},
		"flow at 1.27":       {content: webhook("FlowSchema", "flowcontrol.apiserver.k8s.io/v1beta2"), target: "1.27", want: []string{"api.deprecated", "v1beta3."}},
		"old flow at 1.30":   {content: webhook("FlowSchema", "flowcontrol.apiserver.k8s.io/v1beta1"), want: []string{"to flowcontrol.apiserver.k8s.io/v1 "}, code: 1},
		"ingress at 1.16":    {content: webhook("Ingress", "extensions/v1beta1"), target: "1.16", want: []string{"networking.k8s.io/v1beta1."}},
		"crd v1beta1":        {content: crd("  version: v1\n  validation: {openAPIV3Schema: {type: object}}\n"), target: "1.20", want: []string{"api.deprecated"}, reject: []string{"crd."}},
		"crd without schema": {content: crd("  version: v1\n"), target: "1.20", want: []string{"[MEDIUM]", "crd.schema"}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if test.target == "" {
				test.target = "1.30"
			}
			code, output := scan(t, test.content, "--target", test.target)
			if code != test.code {
				t.Errorf("code %d, want %d", code, test.code)
			}
			for _, part := range test.want {
				if !strings.Contains(output, part) {
					t.Errorf("missing %q", part)
				}
			}
			for _, part := range test.reject {
				if strings.Contains(output, part) {
					t.Errorf("unexpected %q", part)
				}
			}
			if t.Failed() {
				t.Log(output)
			}
		})
	}
}

func TestTextReportEscapesManifestText(t *testing.T) {
	_, output := scan(t, "kind: \"Pod\\n::error::x\"\nmetadata: {name: \"x\\n::stop-commands::abc\\e[2J\"}\n---\nkind: Role\nmetadata: {name: \"y\\u202e\\n##[error]z\"}\n")
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "::") || strings.Contains(line, "##[") {
			t.Errorf("command in output: %q", line)
		}
	}
	if strings.ContainsAny(output, "\x1b\u202e") || !strings.Contains(output, `x\n:\u003astop-commands`) {
		t.Errorf("unescaped output:\n%s", output)
	}
}

func TestSymbolicLinks(t *testing.T) {
	base := t.TempDir()
	tree, outside := filepath.Join(base, "tree"), filepath.Join(base, "outside")
	for _, directory := range []string{tree, outside} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	manifest := []byte("apiVersion: v1\nkind: Secret\nmetadata: {name: s}\n")
	for _, path := range []string{filepath.Join(tree, "a.yaml"), filepath.Join(outside, "b.yaml")} {
		if err := os.WriteFile(path, manifest, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		filepath.Join(tree, "same.yaml"): "a.yaml",
		filepath.Join(tree, "b.yaml"):    "../outside/b.yaml",
		filepath.Join(tree, "loop"):      ".",
		filepath.Join(base, "to-tree"):   "tree",
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Skip(err)
		}
	}
	for _, path := range []string{tree, filepath.Join(base, "to-tree")} {
		if code, output := run("scan", path); code != ExitOK || !strings.Contains(output, "Evidence: 2 files") {
			t.Errorf("%s: code %d\n%s", path, code, output)
		}
	}
	if err := os.Symlink("gone.yaml", filepath.Join(tree, "broken.yaml")); err != nil {
		t.Fatal(err)
	}
	if code, output := run("scan", tree); code != ExitError {
		t.Errorf("broken link: code %d\n%s", code, output)
	}
}

func TestOutputFile(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "app.yaml")
	content := []byte("apiVersion: v1\nkind: Secret\nmetadata: {name: s}\n")
	if err := os.WriteFile(input, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, output := run("scan", root, "--output", input); code != ExitError || !strings.Contains(output, "one of the scanned manifests") {
		t.Errorf("code %d: %s", code, output)
	}
	if after, _ := os.ReadFile(input); !bytes.Equal(after, content) {
		t.Error("the manifest was changed")
	}

	victim, report := filepath.Join(t.TempDir(), "victim"), filepath.Join(root, "report.json")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, report); err != nil {
		t.Skip(err)
	}
	if code, output := run("scan", input, "--output", report); code != ExitOK {
		t.Errorf("code %d: %s", code, output)
	}
	if after, _ := os.ReadFile(victim); string(after) != "keep" {
		t.Error("the report went through the link")
	}
	if after, _ := os.ReadFile(report); !strings.Contains(string(after), "KubeProof") {
		t.Errorf("no report: %q", after)
	}
	if code, output := run("scan", input, "--output", os.DevNull); code != ExitOK {
		t.Errorf("code %d: %s", code, output)
	}
}

func TestFailedWriteKeepsTheOldReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := writeFile(path, nil, func(io.Writer) error { return errors.New("disk full") })
	content, _ := os.ReadFile(path)
	entries, _ := os.ReadDir(filepath.Dir(path))
	if err == nil || string(content) != "old" || len(entries) != 1 {
		t.Errorf("err %v, content %q, %d files", err, content, len(entries))
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestFailedStdoutIsAnError(t *testing.T) {
	var stderr bytes.Buffer
	path := filepath.Join("..", "..", "testdata", "kubernetes", "safe.yaml")
	if code := Run([]string{"scan", path}, failingWriter{}, &stderr, version.BuildInfo{}); code != ExitError {
		t.Errorf("code %d", code)
	}
}
