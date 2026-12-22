package oauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	bareRefusalWait   = 10 * time.Minute
	probeClaimLasts   = 35 * time.Second
	failedProbeFirst  = 20 * time.Second
	failedProbeMax    = 10 * time.Minute
	cooldownSlackMost = 30 * time.Second
	admitTries        = 100
	backgroundSpacing = 5 * time.Second
)

type CoolingError struct {
	Endpoint string
	Next     time.Time
	Probing  bool
}

func (e *CoolingError) Error() string {
	why := "asked us to wait"
	if e.Probing {
		why = "is being retried now"
	}
	return fmt.Sprintf("%v: token endpoint %s %s; next try at %s", ErrRefreshTransient, e.Endpoint, why, e.Next.Format(time.RFC3339))
}

func (e *CoolingError) Unwrap() error { return ErrRefreshTransient }

type heldByEndpoint struct {
	error
	wait *CoolingError
}

func (h heldByEndpoint) Unwrap() error { return h.error }

func EndpointWait(err error) (*CoolingError, bool) {
	var cooling *CoolingError
	if errors.As(err, &cooling) {
		return cooling, true
	}
	var held heldByEndpoint
	if errors.As(err, &held) && held.wait != nil {
		return held.wait, true
	}
	return nil, false
}

type endpointState struct {
	epoch    uint64
	until    time.Time
	slack    time.Duration
	claim    time.Time
	failed   time.Duration
	recorded bool
	turn     time.Time
}

func (s *endpointState) closed() bool    { return !s.until.IsZero() }
func (s *endpointState) next() time.Time { return s.until.Add(s.slack) }

type Cooldowns struct {
	now    func() time.Time
	slack  func() time.Duration
	store  *cooldownStore
	states sync.Map
}

func OpenCooldowns(stateDir string, logger *log.Logger) *Cooldowns {
	return &Cooldowns{now: time.Now, slack: randomSlack, store: newCooldownStore(stateDir, logger)}
}

func randomSlack() time.Duration {
	return time.Second + rand.N(cooldownSlackMost-time.Second+1)
}

func endpointKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if scheme == "https" && port == "443" || scheme == "http" && port == "80" {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}

type ticket struct {
	key   string
	epoch uint64
	probe bool
	claim string
}

type endpointAnswer struct {
	sent       bool
	status     int
	oauthError bool
	wait       time.Duration
}

func (a endpointAnswer) closes() (time.Duration, bool) {
	switch {
	case a.status == http.StatusTooManyRequests && a.wait <= 0:
		return bareRefusalWait, true
	case a.status == http.StatusTooManyRequests, a.status == http.StatusServiceUnavailable && a.wait > 0:
		return a.wait, true
	}
	return 0, false
}

func (a endpointAnswer) opens() bool {
	switch a.status {
	case http.StatusOK:
		return true
	case http.StatusBadRequest, http.StatusUnauthorized:
		return a.oauthError
	}
	return false
}

var openingNestedErrors = map[string]bool{
	"invalid_request": true, "invalid_client": true, "invalid_grant": true, "unauthorized_client": true,
	"unsupported_grant_type": true, "invalid_scope": true, "access_denied": true,
	"unsupported_response_type": true, "server_error": true,
	"authorization_pending": true, "slow_down": true, "expired_token": true,
	"authentication_error": true, "invalid_request_error": true, "permission_error": true,
}

func endpointBusy(code string) bool { return code != "slow_down" && isBackOffCode(code) }

func carriesOAuthError(body []byte) bool {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || len(e.Error) == 0 {
		return false
	}
	var flat string
	if json.Unmarshal(e.Error, &flat) == nil {
		return flat != "" && !endpointBusy(flat)
	}
	var nested struct {
		Type string `json:"type"`
		Code string `json:"code"`
	}
	if json.Unmarshal(e.Error, &nested) != nil || endpointBusy(nested.Type) || endpointBusy(nested.Code) {
		return false
	}
	return openingNestedErrors[nested.Type] || openingNestedErrors[nested.Code]
}

func (c *Cooldowns) state(key string) *atomic.Pointer[endpointState] {
	if p, ok := c.states.Load(key); ok {
		return p.(*atomic.Pointer[endpointState])
	}
	fresh := &atomic.Pointer[endpointState]{}
	fresh.Store(&endpointState{})
	p, _ := c.states.LoadOrStore(key, fresh)
	return p.(*atomic.Pointer[endpointState])
}

func (c *Cooldowns) refusal(key string, s *endpointState, now time.Time) error {
	switch {
	case !s.closed():
		return nil
	case now.Before(s.next()):
		return &CoolingError{Endpoint: key, Next: s.next()}
	case now.Before(s.claim):
		return &CoolingError{Endpoint: key, Next: s.claim, Probing: true}
	}
	return nil
}

func (c *Cooldowns) Check(endpoint string) error {
	key := endpointKey(endpoint)
	if key == "" {
		return nil
	}
	p, now := c.state(key), c.now().Round(0)
	c.learn(key, p, now)
	return c.refusal(key, p.Load(), now)
}

func (c *Cooldowns) learn(key string, p *atomic.Pointer[endpointState], now time.Time) (storedClosure, bool) {
	for {
		s := p.Load()
		if s.closed() && s.until.After(now.Add(cooldownFarthest)) {
			p.CompareAndSwap(s, &endpointState{epoch: s.epoch + 1, turn: s.turn})
			continue
		}
		found, usable := c.store.read(endpointHash(key), now)
		if !usable {
			return found, false
		}
		next := *s
		switch {
		case found.until.IsZero() && s.closed() && s.recorded:
			next = endpointState{epoch: s.epoch + 1, turn: s.turn}
		case found.until.IsZero():
			return found, true
		case found.until.After(s.until), s.recorded && found.until.Before(s.until):
			next = endpointState{epoch: s.epoch + 1, until: found.until, slack: c.slack(), claim: found.claim, failed: s.failed, recorded: true, turn: s.turn}
		case found.until.Equal(s.until):
			next.recorded = true
			if found.claim.After(s.claim) {
				next.claim = found.claim
			}
		}
		if next == *s || p.CompareAndSwap(s, &next) {
			return found, true
		}
	}
}

func (c *Cooldowns) admit(endpoint string) (ticket, error) {
	key := endpointKey(endpoint)
	if key == "" {
		return ticket{}, nil
	}
	p := c.state(key)
	for range admitTries {
		now := c.now().Round(0)
		found, usable := c.learn(key, p, now)
		s := p.Load()
		if err := c.refusal(key, s, now); err != nil {
			return ticket{}, err
		}
		if !s.closed() {
			return ticket{key: key, epoch: s.epoch}, nil
		}
		t := ticket{key: key, epoch: s.epoch, probe: true}
		if usable && found.until.Equal(s.until) && found.claims < lastClaim {
			name, taken, err := c.store.take(key, s.until, found.claims+1, now)
			if err == nil && !taken {
				continue
			}
			t.claim = name
		}
		if c.claim(p, s, t, now) {
			return t, nil
		}
	}
	return ticket{}, &CoolingError{Endpoint: key, Next: c.now().Round(0).Add(probeClaimLasts), Probing: true}
}

func (c *Cooldowns) claim(p *atomic.Pointer[endpointState], s *endpointState, t ticket, now time.Time) bool {
	for {
		claimed := *s
		claimed.claim = now.Add(probeClaimLasts)
		if p.CompareAndSwap(s, &claimed) {
			return true
		}
		if s = p.Load(); t.claim == "" || s.epoch != t.epoch {
			if t.claim != "" {
				c.store.giveBack(t.claim)
			}
			return false
		}
	}
}

func (c *Cooldowns) settle(t ticket, a endpointAnswer) (held bool) {
	if t.key == "" {
		return false
	}
	p := c.state(t.key)
	for {
		s, now := p.Load(), c.now().Round(0)
		next, held := s.after(t, a, now, c.slack)
		switch {
		case next == nil:
			return held
		case !a.sent && t.claim != "":
			c.store.giveBack(t.claim)
		case !next.closed():
			c.store.opened(t.key, s.until, now)
		}
		if !p.CompareAndSwap(s, next) {
			continue
		}
		if a.sent && next.closed() && c.store.shut(t.key, next.until, now) {
			c.record(p, next.epoch)
		}
		return held
	}
}

func (c *Cooldowns) record(p *atomic.Pointer[endpointState], epoch uint64) {
	for {
		s := p.Load()
		if s.epoch != epoch || s.recorded {
			return
		}
		recorded := *s
		recorded.recorded = true
		if p.CompareAndSwap(s, &recorded) {
			return
		}
	}
}

func (s *endpointState) after(t ticket, a endpointAnswer, now time.Time, slack func() time.Duration) (*endpointState, bool) {
	own := t.probe && t.epoch == s.epoch && s.closed()
	if wait, ok := a.closes(); ok {
		until := wholeSecond(now.Add(wait))
		if !own && s.closed() && !until.After(s.until) {
			return nil, true
		}
		return &endpointState{epoch: s.epoch + 1, until: until, slack: slack(), failed: s.failed, turn: s.turn}, true
	}
	if !own {
		return nil, false
	}
	next := *s
	next.claim = time.Time{}
	switch {
	case !a.sent:
		return &next, false
	case a.opens():
		return &endpointState{epoch: s.epoch + 1, turn: s.turn}, false
	}
	next.epoch++
	next.failed = min(max(2*s.failed, failedProbeFirst), failedProbeMax)
	next.until, next.slack, next.recorded = wholeSecond(now.Add(next.failed)), 0, false
	return &next, true
}

func wholeSecond(t time.Time) time.Time {
	if whole := t.Truncate(time.Second); whole.Before(t) {
		return whole.Add(time.Second)
	}
	return t
}

func (c *Cooldowns) closedError(endpoint string, met error) error {
	if err := c.Check(endpoint); err != nil {
		return err
	}
	return met
}

func (c *Cooldowns) wait(endpoint string) time.Duration {
	key := endpointKey(endpoint)
	if key == "" {
		return 0
	}
	now := c.now().Round(0)
	if e, ok := c.refusal(key, c.state(key).Load(), now).(*CoolingError); ok {
		return e.Next.Sub(now)
	}
	return 0
}

func (c *Cooldowns) backgroundTurn(endpoint string) time.Duration {
	key := endpointKey(endpoint)
	if key == "" {
		return 0
	}
	p := c.state(key)
	for {
		s, now := p.Load(), c.now().Round(0)
		if s.closed() {
			return 0
		}
		next := *s
		next.turn = now
		if after := s.turn.Add(backgroundSpacing); !s.turn.IsZero() && after.After(now) {
			next.turn = after
		}
		if p.CompareAndSwap(s, &next) {
			return next.turn.Sub(now)
		}
	}
}

func (c *Cooldowns) Ask(endpoint string, client *http.Client, send func(*http.Client) (Tokens, error)) (Tokens, error) {
	if client == nil {
		return Tokens{}, fmt.Errorf("%w: no http client", ErrRefreshTransient)
	}
	t, err := c.admit(endpoint)
	if err != nil {
		return Tokens{}, err
	}
	seen := &watchedTransport{next: client.Transport, now: c.now}
	watched := *client
	watched.Transport = seen
	watched.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	tok, err := send(&watched)
	if c.settle(t, seen.answer) && err != nil {
		held := heldByEndpoint{error: err}
		held.wait, _ = c.Check(endpoint).(*CoolingError)
		err = held
	}
	return tok, err
}

type watchedTransport struct {
	next   http.RoundTripper
	now    func() time.Time
	answer endpointAnswer
}

func (w *watchedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	next := w.next
	if next == nil {
		next = http.DefaultTransport
	}
	w.answer = endpointAnswer{sent: true}
	resp, err := next.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	w.answer.status = resp.StatusCode
	w.answer.wait = retryAfter(resp.Header, w.now())
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body = replayedBody{Reader: io.MultiReader(bytes.NewReader(raw), resp.Body), Closer: resp.Body}
		w.answer.oauthError = carriesOAuthError(raw)
	}
	return resp, nil
}

type replayedBody struct {
	io.Reader
	io.Closer
}
