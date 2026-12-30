package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/vikozs/kubeproof/internal/model"
)

const scopeStatement = "Static manifest analysis only; no cluster connectivity or runtime rehearsal was performed."

func Build(input, target, failOn string, threshold model.Severity, files, documents int, resources []model.Resource, allFindings []model.Finding) model.Report {
	byKind := make(map[string]int)
	for _, resource := range resources {
		kind := resource.Kind
		if kind == "" {
			kind = "<missing>"
		}
		byKind[kind]++
	}

	bySeverity := map[model.Severity]int{
		model.SeverityCritical: 0,
		model.SeverityHigh:     0,
		model.SeverityMedium:   0,
		model.SeverityLow:      0,
		model.SeverityInfo:     0,
	}
	var findings []model.Finding
	for _, finding := range allFindings {
		if model.SeverityAtLeast(finding.Severity, threshold) {
			findings = append(findings, finding)
			bySeverity[finding.Severity]++
		}
	}
	if findings == nil {
		findings = []model.Finding{}
	}
	model.SortFindings(findings)

	return model.Report{
		SchemaVersion: "1",
		Scan: model.Scan{
			Input:             input,
			TargetKubernetes:  target,
			SeverityThreshold: threshold,
			FailOn:            failOn,
		},
		Summary: model.Summary{
			Files:              files,
			Documents:          documents,
			Resources:          len(resources),
			TotalFindings:      len(findings),
			SuppressedFindings: len(allFindings) - len(findings),
			ByKind:             byKind,
			BySeverity:         bySeverity,
		},
		Findings: findings,
		Scope:    scopeStatement,
	}
}

func Write(writer io.Writer, format string, report model.Report) error {
	// The report is built in memory, so a write error cannot go unnoticed.
	var buffer bytes.Buffer
	switch strings.ToLower(format) {
	case "text":
		writeText(&buffer, report)
	case "json":
		encoder := json.NewEncoder(&buffer)
		encoder.SetIndent("", "  ")
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(report); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported output format %q (expected text or json)", format)
	}
	_, err := writer.Write(buffer.Bytes())
	return err
}

func writeText(writer *bytes.Buffer, report model.Report) {
	fmt.Fprintln(writer, "KubeProof static manifest assurance")
	fmt.Fprintf(writer, "Target Kubernetes: %s\n", report.Scan.TargetKubernetes)
	fmt.Fprintf(writer, "Evidence: %d files, %d documents, %d resources\n",
		report.Summary.Files, report.Summary.Documents, report.Summary.Resources)
	fmt.Fprintf(writer, "Findings: %d  critical=%d high=%d medium=%d low=%d info=%d\n",
		report.Summary.TotalFindings,
		report.Summary.BySeverity[model.SeverityCritical],
		report.Summary.BySeverity[model.SeverityHigh],
		report.Summary.BySeverity[model.SeverityMedium],
		report.Summary.BySeverity[model.SeverityLow],
		report.Summary.BySeverity[model.SeverityInfo],
	)
	if report.Summary.SuppressedFindings > 0 {
		fmt.Fprintf(writer, "Suppressed below %s: %d\n", report.Scan.SeverityThreshold, report.Summary.SuppressedFindings)
	}
	fmt.Fprintln(writer)

	if len(report.Findings) == 0 {
		fmt.Fprintf(writer, "No findings at or above severity %s.\n\n", report.Scan.SeverityThreshold)
	} else {
		for _, finding := range report.Findings {
			fmt.Fprintf(writer, "[%s] %s %s\n", strings.ToUpper(string(finding.Severity)), finding.ID, finding.RuleID)
			fmt.Fprintf(writer, "  Resource: %s\n", model.Printable(finding.Resource))
			fmt.Fprintf(writer, "  Source: %s\n", model.Printable(finding.Source.String()))
			fmt.Fprintf(writer, "  Risk: %s\n", model.Printable(finding.Message))
			fmt.Fprintf(writer, "  Fix: %s\n\n", model.Printable(finding.Remediation))
		}
	}

	kinds := make([]string, 0, len(report.Summary.ByKind))
	for kind := range report.Summary.ByKind {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	if len(kinds) > 0 {
		fmt.Fprintln(writer, "Resource inventory:")
		for _, kind := range kinds {
			fmt.Fprintf(writer, "  %s: %d\n", model.Printable(kind), report.Summary.ByKind[kind])
		}
		fmt.Fprintln(writer)
	}
	fmt.Fprintf(writer, "Scope: %s\n", report.Scope)
}
