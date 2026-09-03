package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vikozs/kubeproof/internal/analyze"
	"github.com/vikozs/kubeproof/internal/kubeversion"
	"github.com/vikozs/kubeproof/internal/manifest"
	"github.com/vikozs/kubeproof/internal/model"
	"github.com/vikozs/kubeproof/internal/report"
	"github.com/vikozs/kubeproof/internal/version"
)

const (
	ExitOK       = 0
	ExitFindings = 1
	ExitError    = 2
)

const defaultTarget = "1.30"

type scanOptions struct {
	target    string
	format    string
	output    string
	severity  string
	failOn    string
	inputPath string
}

func Run(args []string, stdout, stderr io.Writer, build version.BuildInfo) int {
	if len(args) == 0 {
		printHelp(stdout)
		return ExitOK
	}

	switch args[0] {
	case "help", "-h", "--help":
		printHelp(stdout)
		return ExitOK
	case "version":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "error: version does not accept arguments")
			return ExitError
		}
		fmt.Fprintln(stdout, build.String())
		return ExitOK
	case "scan":
		return runScan(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", args[0])
		printHelp(stderr)
		return ExitError
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	options, help, err := parseScanArgs(args)
	if help {
		printScanHelp(stdout)
		return ExitOK
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n\n", err)
		printScanHelp(stderr)
		return ExitError
	}

	target, err := kubeversion.Parse(options.target)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}
	threshold, err := model.ParseSeverity(options.severity)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}

	var failThreshold model.Severity
	if options.failOn != "off" {
		failThreshold, err = model.ParseSeverity(options.failOn)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid fail-on threshold: %v\n", err)
			return ExitError
		}
	}
	if options.format != "text" && options.format != "json" {
		fmt.Fprintf(stderr, "error: unsupported output format %q (expected text or json)\n", options.format)
		return ExitError
	}

	collected, err := manifest.Load(options.inputPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}
	findings := analyze.Resources(collected.Resources, target)
	built := report.Build(
		filepath.ToSlash(filepath.Clean(options.inputPath)),
		target.String(),
		options.failOn,
		threshold,
		len(collected.Files),
		collected.Documents,
		collected.Resources,
		findings,
	)

	writer := stdout
	var outputFile *os.File
	if options.output != "" && options.output != "-" {
		outputFile, err = os.Create(options.output)
		if err != nil {
			fmt.Fprintf(stderr, "error: create output file %q: %v\n", options.output, err)
			return ExitError
		}
		writer = outputFile
	}
	if err = report.Write(writer, options.format, built); err != nil {
		if outputFile != nil {
			_ = outputFile.Close()
		}
		fmt.Fprintf(stderr, "error: write report: %v\n", err)
		return ExitError
	}
	if outputFile != nil {
		if err = outputFile.Close(); err != nil {
			fmt.Fprintf(stderr, "error: close output file %q: %v\n", options.output, err)
			return ExitError
		}
	}

	if options.failOn != "off" {
		for _, finding := range findings {
			if model.SeverityAtLeast(finding.Severity, failThreshold) {
				return ExitFindings
			}
		}
	}
	return ExitOK
}

func parseScanArgs(args []string) (scanOptions, bool, error) {
	options := scanOptions{
		target:   defaultTarget,
		format:   "text",
		severity: "info",
		failOn:   "high",
	}
	set := flag.NewFlagSet("scan", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	set.StringVar(&options.target, "target", options.target, "")
	set.StringVar(&options.target, "target-kubernetes-version", options.target, "")
	set.StringVar(&options.format, "format", options.format, "")
	set.StringVar(&options.output, "output", options.output, "")
	set.StringVar(&options.severity, "severity", options.severity, "")
	set.StringVar(&options.failOn, "fail-on", options.failOn, "")

	reordered, path, help, err := reorderScanArgs(args)
	if err != nil || help {
		return options, help, err
	}
	if err = set.Parse(reordered); err != nil {
		return options, false, errors.New(strings.TrimPrefix(err.Error(), "flag provided but not defined: "))
	}
	options.target = strings.TrimSpace(options.target)
	options.format = strings.ToLower(strings.TrimSpace(options.format))
	options.output = strings.TrimSpace(options.output)
	options.severity = strings.ToLower(strings.TrimSpace(options.severity))
	options.failOn = strings.ToLower(strings.TrimSpace(options.failOn))
	options.inputPath = path
	return options, false, nil
}

func reorderScanArgs(args []string) ([]string, string, bool, error) {
	knownFlags := map[string]bool{
		"--target":                    true,
		"--target-kubernetes-version": true,
		"--format":                    true,
		"--output":                    true,
		"--severity":                  true,
		"--fail-on":                   true,
	}
	var flags []string
	var paths []string
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if arg == "-h" || arg == "--help" {
			return nil, "", true, nil
		}
		if arg == "--" {
			paths = append(paths, args[index+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") {
			name := arg
			if before, _, found := strings.Cut(arg, "="); found {
				name = before
			}
			if !knownFlags[name] {
				return nil, "", false, fmt.Errorf("unknown flag %q", name)
			}
			flags = append(flags, arg)
			if !strings.Contains(arg, "=") {
				if index+1 >= len(args) {
					return nil, "", false, fmt.Errorf("flag %s requires a value", arg)
				}
				index++
				flags = append(flags, args[index])
			}
			continue
		}
		paths = append(paths, arg)
	}
	if len(paths) == 0 {
		return nil, "", false, errors.New("scan requires exactly one file or directory path")
	}
	if len(paths) > 1 {
		return nil, "", false, fmt.Errorf("scan accepts one path, received %d", len(paths))
	}
	return flags, paths[0], false, nil
}

func printHelp(writer io.Writer) {
	fmt.Fprintln(writer, `KubeProof provides deterministic static assurance for Kubernetes manifests.

Usage:
  kubeproof scan <path> [flags]
  kubeproof version
  kubeproof help

Commands:
  scan       Analyze YAML manifest files without connecting to a cluster
  version    Print build version information

Run "kubeproof scan --help" for scan flags.`)
}

func printScanHelp(writer io.Writer) {
	fmt.Fprintln(writer, `Usage:
  kubeproof scan <path> [flags]

Flags:
  --target <version>                       Target Kubernetes version (default 1.30)
  --target-kubernetes-version <version>    Alias for --target
  --format <text|json>                     Report format (default text)
  --output <path|->                        Write report to a file, or - for stdout
  --severity <level>                       Minimum reported severity (default info)
  --fail-on <level|off>                    Exit 1 at or above threshold (default high)
  -h, --help                               Show scan help

Severity levels: info, low, medium, high, critical.
Exit codes: 0 success, 1 findings reached fail-on, 2 usage or scan error.`)
}
