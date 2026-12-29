package oauth

import (
	"context"
	"errors"
	"net/http"
)

var ErrOperationBusy = errors.New("oauth: credential operation busy")

func (m *Manager) BeginLogin(name string) error {
	if err := m.begin(); err != nil {
		return err
	}
	defer m.work.Done()
	if err := checkName(name); err != nil {
		return err
	}
	m.loginMu.Lock()
	defer m.loginMu.Unlock()
	if m.logins[name] {
		return ErrOperationBusy
	}
	if st := m.lookup(name); st != nil {
		st.mu.Lock()
		busy := st.flight != nil
		st.mu.Unlock()
		if busy {
			return ErrOperationBusy
		}
	}
	if m.logins == nil {
		m.logins = map[string]bool{}
	}
	m.logins[name] = true
	return nil
}

func (m *Manager) CancelLogin(name string) {
	m.loginMu.Lock()
	delete(m.logins, name)
	m.loginMu.Unlock()
}

func (m *Manager) CompleteLogin(ctx context.Context, cfg Config, code, state, verifier string, port int) error {
	if err := m.begin(); err != nil {
		return err
	}
	defer m.work.Done()
	if err := checkName(cfg.Name); err != nil {
		return err
	}
	m.loginMu.Lock()
	reserved := m.logins[cfg.Name]
	m.loginMu.Unlock()
	p, pinned := PinnedProvider(cfg.Grant)
	if !reserved || !pinned || !p.Pinned(cfg) {
		return ErrOperationBusy
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.sendCtx, cancel)
	defer stop()
	defer cancel()
	if err := ctx.Err(); err != nil {
		if m.closing() {
			return ErrStopped
		}
		return err
	}
	tok, err := m.ask(p.TokenURL, func(client *http.Client) (Tokens, error) {
		return p.Endpoint(port, m.withClientSecretFile(cfg).ClientSecretFile).ExchangeCode(ctx, client, code, state, verifier)
	})
	if err != nil {
		if m.closing() {
			m.uncertain()
			return ErrStopped
		}
		return err
	}
	if err = (pinnedGrant{p}).Validate(cfg, tok); err != nil {
		return err
	}
	m.loginMu.Lock()
	defer m.loginMu.Unlock()
	if !m.logins[cfg.Name] {
		return ErrOperationBusy
	}
	saved := newTokenState(tok, m.now())
	m.diskMu.Lock()
	defer m.diskMu.Unlock()
	if err = m.saveFile(cfg, saved); err != nil {
		m.uncertain()
		return ErrDrainUncertain
	}
	m.installState(cfg, saved)
	return nil
}
