package oauth

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/BurntSushi/toml"
)

var ErrCooldownsUnreadable = errors.New("the waits on disk cannot be read; one kept in memory ends when the agent restarts")

type Closure struct {
	Endpoint string
	Until    time.Time
}

func (c *Cooldowns) stored() ([]cooldownEntry, *cooldownDir, error) {
	d, usable := c.store.open(false)
	if !usable {
		return nil, nil, ErrCooldownsUnreadable
	}
	if d == nil {
		return nil, nil, nil
	}
	entries, err := c.store.entries(d, c.now())
	if err != nil {
		d.close()
		return nil, nil, ErrCooldownsUnreadable
	}
	return entries, d, nil
}

func (c *Cooldowns) List(endpoints []string) ([]Closure, error) {
	entries, d, err := c.stored()
	if d == nil {
		return nil, err
	}
	defer d.close()
	names := map[string]string{}
	for _, e := range endpoints {
		if key := endpointKey(e); key != "" {
			names[endpointHash(key)] = key
		}
	}
	latest := map[string]time.Time{}
	for _, e := range entries {
		if e.claim == 0 && e.until.After(latest[e.hash]) {
			latest[e.hash] = e.until
		}
	}
	var out []Closure
	for hash, until := range latest {
		name := names[hash]
		if name == "" {
			name = hash
		}
		out = append(out, Closure{Endpoint: name, Until: until})
	}
	slices.SortFunc(out, func(a, b Closure) int { return a.Until.Compare(b.Until) })
	return out, nil
}

func (c *Cooldowns) Clear(which string) (int, error) {
	entries, d, err := c.stored()
	if d == nil {
		return 0, err
	}
	defer d.close()
	hash := which
	if key := endpointKey(which); key != "" {
		hash = endpointHash(key)
	}
	cleared := map[string]bool{}
	for _, e := range entries {
		if which == "" || e.hash == hash {
			d.remove(e.name)
			cleared[e.hash] = true
		}
	}
	return len(cleared), nil
}

func StoredEndpoints(stateDir string) []string {
	files, _ := filepath.Glob(filepath.Join(stateDir, "oauth", "*.toml"))
	var out []string
	for _, f := range files {
		if fi, err := os.Lstat(f); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(f)
		var form struct {
			TokenURL string `toml:"token_url"`
		}
		if err == nil && toml.Unmarshal(raw, &form) == nil && form.TokenURL != "" {
			out = append(out, form.TokenURL)
		}
	}
	return out
}
