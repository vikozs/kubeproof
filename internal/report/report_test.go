package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vikozs/kubeproof/internal/model"
)

func TestJSONIsDeterministic(t *testing.T) {
	resources := []model.Resource{
		{Kind: "Service"},
		{Kind: "Deployment"},
		{Kind: "Service"},
	}
	findings := []model.Finding{
		{RuleID: "z", Severity: model.SeverityLow, Message: "low"},
		{RuleID: "a", Severity: model.SeverityHigh, Message: "high"},
	}
	built := Build(".", "1.30", "high", model.SeverityInfo, 1, 2, resources, findings)
	var first, second bytes.Buffer
	if err := Write(&first, "json", built); err != nil {
		t.Fatal(err)
	}
	if err := Write(&second, "json", built); err != nil {
		t.Fatal(err)
	}
	if first.String() != second.String() {
		t.Fatal("JSON output is not deterministic")
	}
	var decoded model.Report
	if err := json.Unmarshal(first.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
}

func TestTextStatesScopeHonestly(t *testing.T) {
	built := Build(".", "1.30", "high", model.SeverityInfo, 1, 1, nil, nil)
	var output bytes.Buffer
	if err := Write(&output, "text", built); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "no cluster connectivity or runtime rehearsal") {
		t.Fatalf("missing scope statement:\n%s", output.String())
	}
}
