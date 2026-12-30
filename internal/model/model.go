package model

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

var severityRanks = map[Severity]int{
	SeverityInfo:     0,
	SeverityLow:      1,
	SeverityMedium:   2,
	SeverityHigh:     3,
	SeverityCritical: 4,
}

func ParseSeverity(value string) (Severity, error) {
	severity := Severity(strings.ToLower(strings.TrimSpace(value)))
	if _, ok := severityRanks[severity]; !ok {
		return "", fmt.Errorf("invalid severity %q (expected info, low, medium, high, or critical)", value)
	}
	return severity, nil
}

func SeverityAtLeast(actual, threshold Severity) bool {
	return severityRanks[actual] >= severityRanks[threshold]
}

func SeverityRank(severity Severity) int {
	return severityRanks[severity]
}

type Source struct {
	Path     string `json:"path"`
	Document int    `json:"document"`
	Item     int    `json:"item,omitempty"`
}

func (s Source) String() string {
	location := fmt.Sprintf("%s#doc=%d", s.Path, s.Document)
	if s.Item > 0 {
		location += fmt.Sprintf(",item=%d", s.Item)
	}
	return location
}

type Resource struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name"`
	// GenerateName is the prefix for a name that the API server completes.
	GenerateName string         `json:"generateName,omitempty"`
	Source       Source         `json:"source"`
	Object       map[string]any `json:"-"`
}

func (r Resource) Reference() string {
	kind := r.Kind
	if kind == "" {
		kind = "<missing-kind>"
	}
	name := r.Name
	if name == "" && r.GenerateName != "" {
		name = r.GenerateName + "<generated>"
	}
	if name == "" {
		name = "<missing-name>"
	}
	if r.Namespace != "" {
		return fmt.Sprintf("%s/%s/%s", kind, r.Namespace, name)
	}
	return fmt.Sprintf("%s/%s", kind, name)
}

type Finding struct {
	ID          string   `json:"id"`
	RuleID      string   `json:"ruleId"`
	Severity    Severity `json:"severity"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
	Resource    string   `json:"resource"`
	Source      Source   `json:"source"`
}

func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		left, right := findings[i], findings[j]
		if SeverityRank(left.Severity) != SeverityRank(right.Severity) {
			return SeverityRank(left.Severity) > SeverityRank(right.Severity)
		}
		if left.Source.Path != right.Source.Path {
			return left.Source.Path < right.Source.Path
		}
		if left.Source.Document != right.Source.Document {
			return left.Source.Document < right.Source.Document
		}
		if left.Source.Item != right.Source.Item {
			return left.Source.Item < right.Source.Item
		}
		if left.RuleID != right.RuleID {
			return left.RuleID < right.RuleID
		}
		return left.Message < right.Message
	})
	for i := range findings {
		findings[i].ID = fmt.Sprintf("KP%03d", i+1)
	}
}

type Summary struct {
	Files              int              `json:"files"`
	Documents          int              `json:"documents"`
	Resources          int              `json:"resources"`
	TotalFindings      int              `json:"totalFindings"`
	SuppressedFindings int              `json:"suppressedFindings"`
	ByKind             map[string]int   `json:"byKind"`
	BySeverity         map[Severity]int `json:"bySeverity"`
}

type Scan struct {
	Input             string   `json:"input"`
	TargetKubernetes  string   `json:"targetKubernetes"`
	SeverityThreshold Severity `json:"severityThreshold"`
	FailOn            string   `json:"failOn"`
}

type Report struct {
	SchemaVersion string    `json:"schemaVersion"`
	Scan          Scan      `json:"scan"`
	Summary       Summary   `json:"summary"`
	Findings      []Finding `json:"findings"`
	Scope         string    `json:"scope"`
}

// Printable makes text from a manifest safe for a terminal and a CI log. It
// escapes control and formatting characters, and breaks up the markers that
// CI systems read as commands.
func Printable(text string) string {
	var out strings.Builder
	for _, char := range text {
		if unicode.IsPrint(char) {
			out.WriteRune(char)
			continue
		}
		out.WriteString(strings.Trim(strconv.QuoteRuneToASCII(char), "'"))
	}
	return strings.NewReplacer("::", `:\u003a`, "##[", `##\u005b`).Replace(out.String())
}
