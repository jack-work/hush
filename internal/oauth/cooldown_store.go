package oauth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	cooldownDirName   = "token-cooldown"
	cooldownFarthest  = retryAfterCeiling + cooldownSlackMost
	cooldownForgotten = 7 * 24 * time.Hour
	lastClaim         = 999
)

var cooldownNameRE = regexp.MustCompile(`^([0-9a-f]{16})\.([1-9][0-9]{0,10})(?:\.claim\.([1-9][0-9]{0,2}))?$`)

type cooldownStore struct {
	dir    string
	owner  func() int
	logger *log.Logger
	said   sync.Map
}

func newCooldownStore(stateDir string, logger *log.Logger) *cooldownStore {
	return &cooldownStore{dir: filepath.Join(stateDir, cooldownDirName), owner: os.Geteuid, logger: logger}
}

func endpointHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:8])
}

func closureName(hash string, until time.Time) string {
	return hash + "." + strconv.FormatInt(until.Unix(), 10)
}

func claimName(hash string, until time.Time, n int) string {
	return closureName(hash, until) + ".claim." + strconv.Itoa(n)
}

type cooldownEntry struct {
	name    string
	ours    bool
	changed time.Time
	hash    string
	until   time.Time
	claim   int
}

type storedClosure struct {
	until  time.Time
	claims int
	claim  time.Time
}

func (s *cooldownStore) sayOnce(key, format string, args ...any) {
	if _, before := s.said.LoadOrStore(key, true); !before {
		s.logger.Printf("oauth: token-cooldown: "+format, args...)
	}
}

func (s *cooldownStore) open(create bool) (*cooldownDir, bool) {
	if create {
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			s.sayOnce("dir", "%v; waits are kept in memory only", err)
			return nil, false
		}
	}
	d, err := openCooldownDir(s.dir, s.owner())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, true
	}
	if err != nil {
		s.sayOnce("dir", "%v; waits are kept in memory only", err)
		return nil, false
	}
	return d, true
}

func (s *cooldownStore) entries(d *cooldownDir, now time.Time) ([]cooldownEntry, error) {
	all, err := d.list()
	if err != nil {
		s.sayOnce("list", "%v; waits are kept in memory only", err)
		return nil, err
	}
	var out []cooldownEntry
	for _, e := range all {
		m := cooldownNameRE.FindStringSubmatch(e.name)
		if m == nil {
			s.sayOnce("name "+e.name, "%q is not a name hush writes; ignored", e.name)
			continue
		}
		secs, _ := strconv.ParseInt(m[2], 10, 64)
		e.hash, e.until = m[1], time.Unix(secs, 0)
		e.claim, _ = strconv.Atoi(m[3])
		if !e.ours && e.claim == 0 {
			s.sayOnce("name "+e.name, "%q is not a plain file of ours; ignored", e.name)
			continue
		}
		if e.until.After(now.Add(cooldownFarthest)) {
			s.sayOnce("name "+e.name, "%q is more than a day ahead; removed", e.name)
			d.remove(e.name)
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *cooldownStore) read(hash string, now time.Time) (storedClosure, bool) {
	d, usable := s.open(false)
	if d == nil {
		return storedClosure{}, usable
	}
	defer d.close()
	entries, err := s.entries(d, now)
	if err != nil {
		return storedClosure{}, false
	}
	var c storedClosure
	for _, e := range entries {
		if e.hash == hash && e.claim == 0 && e.until.After(c.until) {
			c.until = e.until
		}
	}
	for _, e := range entries {
		if e.hash != hash || e.claim <= c.claims || !e.until.Equal(c.until) {
			continue
		}
		c.claims, c.claim = e.claim, time.Time{}
		if e.ours && !e.changed.After(now.Add(probeClaimLasts)) {
			c.claim = e.changed.Add(probeClaimLasts)
		}
	}
	return c, true
}

func (s *cooldownStore) shut(key string, until, now time.Time) bool {
	d, _ := s.open(true)
	if d == nil {
		return false
	}
	defer d.close()
	hash := endpointHash(key)
	name := closureName(hash, until)
	if err := d.create(name, key+"\n", now); err != nil && !(errors.Is(err, fs.ErrExist) && d.ours(name)) {
		s.sayOnce("write", "%v; waits are kept in memory only", err)
		return false
	}
	s.clean(d, hash, until, now, false)
	return true
}

func (s *cooldownStore) opened(key string, until, now time.Time) {
	d, _ := s.open(false)
	if d == nil {
		return
	}
	defer d.close()
	s.clean(d, endpointHash(key), until, now, true)
}

func (s *cooldownStore) clean(d *cooldownDir, hash string, until, now time.Time, too bool) {
	entries, err := s.entries(d, now)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.hash == hash && (e.until.Before(until) || too && e.until.Equal(until)) {
			d.remove(e.name)
		}
	}
}

func (s *cooldownStore) take(key string, until time.Time, n int, now time.Time) (name string, taken bool, err error) {
	d, _ := s.open(false)
	if d == nil {
		return "", false, fmt.Errorf("%s is not usable", s.dir)
	}
	defer d.close()
	name = claimName(endpointHash(key), until, n)
	switch err := d.create(name, "", now); {
	case errors.Is(err, fs.ErrExist):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	return name, true, nil
}

func (s *cooldownStore) giveBack(name string) {
	if d, _ := s.open(false); d != nil {
		defer d.close()
		d.remove(name)
	}
}

func (s *cooldownStore) sweep(now time.Time) {
	d, _ := s.open(false)
	if d == nil {
		return
	}
	defer d.close()
	entries, err := s.entries(d, now)
	if err != nil {
		return
	}
	for _, e := range entries {
		if now.Sub(e.until) > cooldownForgotten {
			d.remove(e.name)
		}
	}
}
