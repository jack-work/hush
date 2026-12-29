package oauth

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// httpDoer lets tests inject a fake transport.
type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

func refusingRedirects(doer httpDoer) (*http.Client, bool) {
	client, ok := doer.(*http.Client)
	if !ok || client == nil {
		return nil, false
	}
	copy := *client
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &copy, true
}

const tokenAnswerMost = 30 * time.Second

func defaultHTTPClient() *http.Client {
	return &http.Client{Timeout: tokenAnswerMost}
}

// doRefresh performs (or joins) a refresh for one config and atomically
// updates the in-memory and on-disk state. Concurrent refresh requests for
// the same config coalesce into a single HTTP call.
func (m *Manager) doRefresh(st *configState) (string, error) { return m.refreshState(st, true) }

func (m *Manager) TryRefresh(name string) (string, error) {
	if err := m.begin(); err != nil {
		return "", err
	}
	defer m.work.Done()
	if err := checkName(name); err != nil {
		return "", err
	}
	st := m.lookup(name)
	if st == nil {
		return "", ErrNotFound
	}
	return m.refreshState(st, false)
}

func (m *Manager) refreshState(st *configState, join bool) (string, error) {
	if err := m.begin(); err != nil {
		return "", err
	}
	defer m.work.Done()
	m.loginMu.Lock()
	if m.logins[st.cfg.Name] {
		m.loginMu.Unlock()
		return "", ErrOperationBusy
	}
	if m.lookup(st.cfg.Name) != st {
		m.loginMu.Unlock()
		return "", ErrStopped
	}
	st.mu.Lock()
	if st.flight != nil {
		existing := st.flight
		st.mu.Unlock()
		m.loginMu.Unlock()
		if !join {
			return "", ErrOperationBusy
		}
		<-existing.done
		return existing.result, existing.err
	}
	if wait := st.retryAfter.Sub(m.now()); wait > 0 {
		err := fmt.Errorf("%w (next attempt in %s)", st.lastErr, wait.Round(time.Second))
		st.mu.Unlock()
		m.loginMu.Unlock()
		return "", err
	}
	op := &refreshOp{done: make(chan struct{})}
	st.flight = op
	st.mu.Unlock()
	m.loginMu.Unlock()

	cur := st.tokens.Load()
	if cur != nil && cur.relogin != "" {
		if disk, ok := m.newerOnDisk(st); ok && disk.relogin == "" {
			m.logger.Printf("oauth: %s has a new login on disk; adopting it", st.cfg.Name)
			st.tokens.Store(&disk)
			m.finish(op, st, disk.access, nil)
			return disk.access, nil
		}
		next, dropped, derr := m.dropTransientLatch(st.cfg, *cur)
		if derr != nil {
			err := fmt.Errorf("%w: %v", ErrRefreshTransient, derr)
			m.finish(op, st, "", err)
			return "", err
		}
		if !dropped {
			err := m.reloginError(st.cfg, cur.relogin)
			m.finish(op, st, "", err)
			return "", err
		}
		st.tokens.Store(&next)
		cur = &next
	}

	tok, err := m.mint(st, currentRefresh(cur))
	m.logRefusal(st.cfg.Name, cur, err)
	if err != nil && m.closing() {
		if !errors.Is(err, ErrStopped) {
			m.uncertain()
		}
		m.finish(op, st, "", ErrStopped)
		return "", ErrStopped
	}
	if errors.Is(err, ErrRefreshPermanent) {
		// A permanent rejection usually means our refresh token was
		// rotated away by another process whose success is already on
		// disk. Adopt the newer disk state instead of failing, unless that
		// process was refused since and latched it.
		if disk, ok := m.newerOnDisk(st); ok {
			st.tokens.Store(&disk)
			if disk.relogin != "" {
				m.logger.Printf("oauth: %s refresh rejected; the newer tokens on disk are latched for sign-in too", st.cfg.Name)
				err := m.reloginError(st.cfg, disk.relogin)
				m.finish(op, st, "", err)
				return "", err
			}
			m.logger.Printf("oauth: %s refresh rejected; adopting newer tokens from disk (rotated by another process)", st.cfg.Name)
			m.finish(op, st, disk.access, nil)
			return disk.access, nil
		}
		if m.closing() {
			m.uncertain()
			m.finish(op, st, "", ErrStopped)
			return "", ErrStopped
		}
		err = m.latchRelogin(st, cur, err)
	}

	if p, ok := PinnedProvider(st.cfg.Grant); err == nil && ok && p.AccountBound() && cur != nil && tok.Metadata["account_id"] != cur.metadata["account_id"] {
		m.uncertain()
		err = m.latchRelogin(st, cur, fmt.Errorf("%w: %s account changed; sign in again", ErrRefreshPermanent, p.Label))
	}
	if err == nil {
		newTok := newTokenState(tok, m.now())
		if !m.keepSuccessor(st, cur, newTok) && m.closing() {
			err = ErrDrainUncertain
		}
	}

	var resultTok string
	if err == nil {
		resultTok = tok.AccessToken
	}
	m.finish(op, st, resultTok, err)
	return resultTok, err
}

// finish publishes the outcome to any callers coalesced onto op and clears
// the in-flight slot.
func (m *Manager) finish(op *refreshOp, st *configState, result string, err error) {
	st.mu.Lock()
	op.result = result
	op.err = err
	close(op.done)
	st.flight = nil
	switch {
	case byEndpoint(err):
	case err != nil && !errors.Is(err, ErrRefreshPermanent) && !errors.Is(err, ErrStopped):
		st.backoff = nextRefreshBackoff(st.backoff)
		st.retryAfter = m.now().Add(max(m.jitter(st.backoff), retryAfterOf(err)))
		st.lastErr = err
	case err == nil:
		st.backoff, st.retryAfter, st.lastErr = 0, time.Time{}, nil
	}
	st.mu.Unlock()
}

const (
	refreshBackoffBase = time.Second
	refreshBackoffMax  = 5 * time.Minute
	retryAfterCeiling  = 24 * time.Hour
)

func nextRefreshBackoff(cur time.Duration) time.Duration {
	if cur <= 0 {
		return refreshBackoffBase
	}
	return min(cur*4, refreshBackoffMax)
}

func equalJitter(d time.Duration) time.Duration {
	half := d / 2
	return half + rand.N(d-half+1)
}

func (m *Manager) retryWait(st *configState) time.Duration {
	st.mu.Lock()
	own := st.retryAfter.Sub(m.now())
	st.mu.Unlock()
	return max(own, m.cooldowns.wait(st.cfg.TokenURL), 0)
}

func byEndpoint(err error) bool {
	var cooling *CoolingError
	var held heldByEndpoint
	return errors.As(err, &cooling) || errors.As(err, &held)
}

// mint asks the config's grant for a fresh access token. The manager knows
// nothing about wire formats; this is the only way to one.
func (m *Manager) mint(st *configState, durable string) (Tokens, error) {
	g, err := grantFor(st.cfg)
	if err != nil {
		return Tokens{}, err
	}
	return m.ask(st.cfg.TokenURL, func(client *http.Client) (Tokens, error) {
		return g.Mint(m.sendCtx, client, m.withClientSecretFile(st.cfg), durable)
	})
}

func (m *Manager) ask(endpoint string, send func(*http.Client) (Tokens, error)) (Tokens, error) {
	client, err := m.mintClient()
	if err != nil {
		return Tokens{}, err
	}
	return m.cooldowns.Ask(endpoint, client, send)
}

const reloginReasonMax = 300

func (m *Manager) latchRelogin(st *configState, cur *plaintextTokens, cause error) error {
	if m.closing() {
		m.uncertain()
		return ErrStopped
	}
	reason := strings.TrimPrefix(cause.Error(), ErrRefreshPermanent.Error()+": ")
	if len(reason) > reloginReasonMax {
		reason = reason[:reloginReasonMax]
	}
	reason = scrubReason(reason, tokenSecrets(cur)...)
	if cur == nil {
		return m.reloginError(st.cfg, reason)
	}
	next := *cur
	next.relogin = reason
	status, code := refusalOf(cause)
	next.reloginStatus = storedStatus(status)
	next.reloginCode = storedCode(code, tokenSecrets(cur)...)
	m.diskMu.Lock()
	err := m.saveFile(st.cfg, next)
	if err == nil {
		st.tokens.Store(&next)
		st.saved()
	}
	m.diskMu.Unlock()
	if err != nil {
		return ErrDrainUncertain
	}
	m.logger.Printf("oauth: %s grant rejected; refusing further refreshes until a new sign-in: %s", st.cfg.Name, m.reloginAdvice(st.cfg))
	return m.reloginError(st.cfg, reason)
}

func (m *Manager) reloginError(cfg Config, reason string) error {
	return fmt.Errorf("%w: %s: %s", ErrRefreshPermanent, reason, m.reloginAdvice(cfg))
}

func (m *Manager) reloginAdvice(cfg Config) string {
	m.mu.RLock()
	advise := m.advise
	m.mu.RUnlock()
	if advise != nil {
		if advice := advise(cfg.Name); advice != "" {
			return advice
		}
	}
	return "run `" + reloginCommand(cfg) + "`"
}

func reloginCommand(cfg Config) string {
	if _, ok := PinnedProvider(cfg.Grant); ok {
		return "hush cred login " + cfg.Name
	}
	if cfg.Grant == "" || cfg.Grant == GrantRefreshToken {
		return "hush oauth login " + cfg.Name
	}
	return "hush oauth register " + cfg.Name
}

func currentRefresh(p *plaintextTokens) string {
	if p == nil {
		return ""
	}
	return p.refresh
}

// newerOnDisk loads the persisted tokens for st and reports whether they
// differ from the in-memory ones and are not a pair st has already replaced. A difference means another process
// refreshed successfully after we loaded ours, so its rotated tokens
// supersede our rejected ones.
func (m *Manager) newerOnDisk(st *configState) (plaintextTokens, bool) {
	m.diskMu.Lock()
	defer m.diskMu.Unlock()
	return m.newerOnDiskLocked(st)
}

func (m *Manager) newerOnDiskLocked(st *configState) (plaintextTokens, bool) {
	_, tok, _, err := m.loadFile(m.filePath(st.cfg.Name))
	if err != nil {
		return plaintextTokens{}, false
	}
	cur := st.tokens.Load()
	if cur != nil && tok.access == cur.access && tok.refresh == cur.refresh || st.outdated(tok) {
		return plaintextTokens{}, false
	}
	return tok, true
}

func tokenSecrets(t *plaintextTokens) []string {
	if t == nil {
		return nil
	}
	return []string{t.access, t.refresh}
}

func (m *Manager) logRefusal(name string, cur *plaintextTokens, err error) {
	status, code := refusalOf(err)
	if status == 0 && code == "" {
		return
	}
	verdict := "transient"
	if errors.Is(err, ErrRefreshPermanent) {
		verdict = "permanent"
	}
	answer := fmt.Sprintf("HTTP %d", status)
	if code = storedCode(code, tokenSecrets(cur)...); code != "" {
		if !knownOAuthErrors[code] {
			code = "unlisted error code"
		}
		answer += ", " + code
	}
	m.logger.Printf("oauth: %s token endpoint refused the refresh (%s): %s", name, answer, verdict)
}

var knownOAuthErrors = map[string]bool{
	"invalid_request": true, "invalid_client": true, "invalid_grant": true,
	"unauthorized_client": true, "unsupported_grant_type": true, "invalid_scope": true,
	"access_denied": true, "server_error": true, "temporarily_unavailable": true,
	"slow_down": true, "authorization_pending": true, "expired_token": true,
	"insufficient_scope": true, "invalid_token": true,
	"invalid_request_error": true, "authentication_error": true, "permission_error": true,
	"not_found_error": true, "rate_limit_error": true, "api_error": true, "overloaded_error": true,
	"refresh_token_expired": true, "refresh_token_reused": true, "refresh_token_invalidated": true,
}
