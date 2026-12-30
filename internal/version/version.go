package version

import (
	"fmt"
	"runtime/debug"
)

var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

type BuildInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
}

func Info() BuildInfo {
	info := BuildInfo{Version: Version, Commit: Commit, Date: Date}
	if info.Version == "dev" {
		// Not a release build: go install records the module version itself.
		if build, ok := debug.ReadBuildInfo(); ok && build.Main.Version != "" && build.Main.Version != "(devel)" {
			info.Version = build.Main.Version
		}
	}
	return info
}

func (i BuildInfo) String() string {
	if i.Commit == "none" {
		return fmt.Sprintf("kubeproof %s", i.Version)
	}
	return fmt.Sprintf("kubeproof %s (%s, %s)", i.Version, i.Commit, i.Date)
}
