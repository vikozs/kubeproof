package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// writeFile writes a report through a temporary file that replaces the target
// at the end. A symbolic link at that path is replaced, never followed, because
// the scanned tree may not be trusted. A failed write leaves the old report.
func writeFile(path string, inputs []string, write func(io.Writer) error) (err error) {
	var mode os.FileMode
	if existing, statErr := os.Stat(path); statErr == nil {
		if existing.IsDir() {
			return fmt.Errorf("%q is a directory", path)
		}
		for _, input := range inputs {
			if info, inputErr := os.Stat(input); inputErr == nil && os.SameFile(existing, info) {
				return fmt.Errorf("%q is one of the scanned manifests", path)
			}
		}
		if !existing.Mode().IsRegular() || strings.HasPrefix(filepath.Clean(path), "/dev/") {
			// A pipe or a device, such as /dev/stdout, cannot be replaced.
			device, openErr := os.OpenFile(path, os.O_WRONLY, 0)
			if openErr != nil {
				return openErr
			}
			return errors.Join(write(device), device.Close())
		}
		if link, linkErr := os.Lstat(path); linkErr == nil && link.Mode().IsRegular() {
			mode = link.Mode().Perm()
		}
	}

	// Opened by hand and not with CreateTemp, so a new report gets the
	// permissions of any other new file.
	name := filepath.Join(filepath.Dir(path), fmt.Sprintf(".kubeproof-%d-%d", os.Getpid(), time.Now().UnixNano()))
	temporary, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(name)
		}
	}()
	if mode != 0 {
		err = temporary.Chmod(mode)
	}
	if err = errors.Join(err, write(temporary), temporary.Close()); err != nil {
		return err
	}
	return os.Rename(name, path)
}
