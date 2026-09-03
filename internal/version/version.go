package version

import "fmt"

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
	return BuildInfo{Version: Version, Commit: Commit, Date: Date}
}

func (i BuildInfo) String() string {
	if i.Commit == "none" {
		return fmt.Sprintf("kubeproof %s", i.Version)
	}
	return fmt.Sprintf("kubeproof %s (%s, %s)", i.Version, i.Commit, i.Date)
}
