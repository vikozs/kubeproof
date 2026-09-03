package manifest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadMultiDocumentAndList(t *testing.T) {
	root := t.TempDir()
	content := `apiVersion: v1
kind: ConfigMap
metadata:
  name: one
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Service
    metadata:
      name: two
  - apiVersion: v1
    kind: Secret
    metadata:
      name: three
`
	path := filepath.Join(root, "objects.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if result.Documents != 2 || len(result.Resources) != 3 {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result.Resources[2].Source.Item != 2 {
		t.Fatalf("expected List item source, got %#v", result.Resources[2].Source)
	}
}

func TestLoadMalformedYAMLReportsLocation(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "broken.yaml")
	if err := os.WriteFile(path, []byte("apiVersion: v1\nkind: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(root)
	if err == nil || !contains(err.Error(), "broken.yaml document 1") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func contains(value, part string) bool {
	return len(value) >= len(part) && (value == part || len(part) == 0 || find(value, part))
}

func find(value, part string) bool {
	for index := 0; index+len(part) <= len(value); index++ {
		if value[index:index+len(part)] == part {
			return true
		}
	}
	return false
}
