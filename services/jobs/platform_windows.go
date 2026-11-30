//go:build windows

package jobs

import (
	"errors"
	"os"
	"os/exec"
)

// tryLockOwner leaves the owner file open without taking a Windows lock.
// A second service can open the same directory. On startup, receipt recovery
// marks running jobs uncertain and refuses to replay them.
func tryLockOwner(f *os.File) error {
	_ = f
	return nil
}

// configureJobProcess cancels the direct child with Process.Kill. Descendants
// can continue running. Python's kill_process_group uses the same fallback
// when os.killpg is unavailable.
func configureJobProcess(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := cmd.Process.Kill(); err != nil {
			return errors.Join(err)
		}
		return nil
	}
}

// processUser: Windows has no unix uid/gid; return the empty user for
// docker (daemon default) instead of the -1 stub Getuid returns.
func processUser() string {
	return ""
}

// isRoot: Windows has no uid-0 notion; never claim root here.
func isRoot() bool {
	return false
}

// isPrivateDir checks only that the path is a directory on Windows.
func isPrivateDir(info os.FileInfo) bool {
	return info.IsDir()
}
