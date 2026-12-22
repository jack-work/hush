package oauth

import (
	"os"
	"path/filepath"
	"time"
)

type cooldownDir struct{ path string }

func openCooldownDir(path string, _ int) (*cooldownDir, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	return &cooldownDir{path: path}, nil
}

func (d *cooldownDir) close() {}

func (d *cooldownDir) list() ([]cooldownEntry, error) {
	found, err := os.ReadDir(d.path)
	if err != nil {
		return nil, err
	}
	var out []cooldownEntry
	for _, f := range found {
		if fi, err := f.Info(); err == nil {
			out = append(out, cooldownEntry{name: f.Name(), ours: fi.Mode().IsRegular(), changed: fi.ModTime()})
		}
	}
	return out, nil
}

func (d *cooldownDir) ours(name string) bool {
	fi, err := os.Lstat(filepath.Join(d.path, name))
	return err == nil && fi.Mode().IsRegular()
}

func (d *cooldownDir) create(name, content string, changed time.Time) error {
	path := filepath.Join(d.path, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, _ = f.WriteString(content)
	f.Close()
	return os.Chtimes(path, changed, changed)
}

func (d *cooldownDir) remove(name string) { _ = os.Remove(filepath.Join(d.path, name)) }
