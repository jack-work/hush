package singleton

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func heldBy(path string, pid int) bool {
	lock, err := os.Stat(path)
	if err != nil {
		return false
	}
	proc := filepath.Join("/proc", strconv.Itoa(pid))
	entries, err := os.ReadDir(filepath.Join(proc, "fd"))
	if err != nil {
		return false
	}
	for _, e := range entries {
		fi, err := os.Stat(filepath.Join(proc, "fd", e.Name()))
		if err != nil || !os.SameFile(lock, fi) {
			continue
		}
		info, err := os.ReadFile(filepath.Join(proc, "fdinfo", e.Name()))
		if err == nil && hasExclusiveFlock(string(info)) {
			return true
		}
	}
	return false
}

func hasExclusiveFlock(fdinfo string) bool {
	for line := range strings.Lines(fdinfo) {
		if f := strings.Fields(line); len(f) > 4 && f[0] == "lock:" && f[2] == "FLOCK" && f[4] == "WRITE" {
			return true
		}
	}
	return false
}
