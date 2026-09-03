package main

import (
	"os"

	"github.com/vikozs/kubeproof/internal/cli"
	"github.com/vikozs/kubeproof/internal/version"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, version.Info()))
}
