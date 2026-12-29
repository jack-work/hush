package oauth

import (
	"slices"
	"time"
)

func (m *Manager) keepSuccessor(st *configState, replaced *plaintextTokens, next plaintextTokens) bool {
	m.diskMu.Lock()
	defer m.diskMu.Unlock()
	err := m.writeFile(st.cfg, next, 0600)
	st.tokens.Store(&next)
	if err == nil {
		st.saved()
		return true
	}
	st.unsaved = true
	st.spent = append(st.spent, currentRefresh(replaced))
	m.logger.Printf("oauth: %s: the refreshed tokens could not be written and are only in memory; if this process dies now, a new sign-in may be needed: %v", st.cfg.Name, err)
	if !st.retrying && m.begin() == nil {
		st.retrying = true
		go func() { defer m.work.Done(); m.retrySave(st) }()
	}
	return false
}

func (m *Manager) retrySave(st *configState) {
	var backoff time.Duration
	for {
		backoff = nextRefreshBackoff(backoff)
		if !m.sleep(st.ctx, m.jitter(backoff)) || m.saveSuccessor(st) {
			return
		}
	}
}

func (m *Manager) saveSuccessor(st *configState) (done bool) {
	m.diskMu.Lock()
	defer m.diskMu.Unlock()
	defer func() { st.retrying = !done }()
	if !st.unsaved || m.lookup(st.cfg.Name) != st {
		return true
	}
	if disk, ok := m.newerOnDiskLocked(st); ok && disk.relogin == "" {
		m.logger.Printf("oauth: %s has a new login on disk; adopting it", st.cfg.Name)
		st.tokens.Store(&disk)
		st.saved()
		return true
	}
	if err := m.writeFile(st.cfg, *st.tokens.Load(), 0600); err != nil {
		m.logger.Printf("oauth: %s: the refreshed tokens are still only in memory: %v", st.cfg.Name, err)
		return false
	}
	st.saved()
	m.logger.Printf("oauth: %s: the refreshed tokens are written now", st.cfg.Name)
	return true
}

func (m *Manager) saveSuccessorsLeft() {
	m.mu.RLock()
	left := make([]*configState, 0, len(m.configs))
	for _, st := range m.configs {
		left = append(left, st)
	}
	m.mu.RUnlock()
	for _, st := range left {
		if !m.saveSuccessor(st) {
			m.uncertain()
			m.logger.Printf("oauth: %s: stopped with refreshed tokens that were never written; a new sign-in may be needed", st.cfg.Name)
		}
	}
}

func (st *configState) saved() { st.unsaved, st.spent = false, nil }

func (st *configState) outdated(disk plaintextTokens) bool {
	return st.unsaved && slices.Contains(st.spent, disk.refresh)
}
