package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikozs/kubeproof/internal/version"
)

func TestVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"version"}, &stdout, &stderr, version.BuildInfo{Version: "1.2.3", Commit: "abc", Date: "today"})
	if code != ExitOK || !strings.Contains(stdout.String(), "1.2.3") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestScanExitThresholdAndArgumentOrder(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "kubernetes", "risky.yaml")
	for _, args := range [][]string{
		{"scan", path, "--target", "1.30", "--fail-on", "critical"},
		{"scan", "--target=1.30", "--fail-on=critical", path},
	} {
		var stdout, stderr bytes.Buffer
		code := Run(args, &stdout, &stderr, version.BuildInfo{})
		if code != ExitFindings {
			t.Fatalf("args=%v code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "api.removed") {
			t.Fatalf("missing API finding:\n%s", stdout.String())
		}
	}
}

func TestScanFailOffAndJSONFile(t *testing.T) {
	input := filepath.Join("..", "..", "testdata", "kubernetes", "safe.yaml")
	output := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	code := Run([]string{"scan", input, "--format", "json", "--output", output, "--fail-on", "off"}, &stdout, &stderr, version.BuildInfo{})
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"schemaVersion": "1"`) {
		t.Fatalf("unexpected JSON:\n%s", data)
	}
}

func TestMalformedManifestUsesErrorExit(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "broken.yaml"), []byte("kind: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := Run([]string{"scan", root}, &stdout, &stderr, version.BuildInfo{})
	if code != ExitError || !strings.Contains(stderr.String(), "parse manifest") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestSeverityFilterDoesNotBypassFailOn(t *testing.T) {
	input := filepath.Join("..", "..", "testdata", "kubernetes", "risky.yaml")
	var stdout, stderr bytes.Buffer
	code := Run([]string{"scan", input, "--severity", "critical", "--fail-on", "high"}, &stdout, &stderr, version.BuildInfo{})
	if code != ExitFindings {
		t.Fatalf("expected fail exit despite report filter, got %d: %s", code, stderr.String())
	}
}

func TestRepresentativeDistributionFixtures(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		expected string
	}{
		{"kubernetes", filepath.Join("..", "..", "testdata", "kubernetes"), "container.latest-tag"},
		{"k3s", filepath.Join("..", "..", "testdata", "k3s"), "pod.host-path"},
		{"openshift", filepath.Join("..", "..", "testdata", "openshift"), "container.privileged"},
		{"crd", filepath.Join("..", "..", "testdata", "crd"), "crd.schema"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run([]string{"scan", test.path, "--target", "1.30", "--format", "json", "--fail-on", "off"}, &stdout, &stderr, version.BuildInfo{})
			if code != ExitOK {
				t.Fatalf("code=%d stderr=%q", code, stderr.String())
			}
			if !strings.Contains(stdout.String(), `"`+test.expected+`"`) {
				t.Fatalf("expected %q in report:\n%s", test.expected, stdout.String())
			}
		})
	}
}

func TestUnknownFlagReportsTheFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"scan", "--sevrity", "high", "testdata"}, &stdout, &stderr, version.BuildInfo{})
	if code != ExitError || !strings.Contains(stderr.String(), `unknown flag "--sevrity"`) {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
}
