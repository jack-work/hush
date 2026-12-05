package credserve

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jack-work/hush/internal/oauth"
)

type remoteLogin struct {
	handle, verifier, state, redirect string
	expires                           time.Time
	completing                        bool
	timer                             *time.Timer
	device                            *oauth.DeviceAuth
}

func controlBody(r *http.Request, target any, empty bool) bool {
	raw, err := io.ReadAll(io.LimitReader(r.Body, (10<<10)+1))
	if err != nil || len(raw) > 10<<10 {
		return false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return empty
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil && decoder.Decode(new(any)) == io.EOF
}

func loginNonce() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

func (s *Server) loginRoute(w http.ResponseWriter, r *http.Request) bool {
	action := ""
	if strings.HasPrefix(r.URL.Path, "/login-start/") {
		action = "start"
	}
	if strings.HasPrefix(r.URL.Path, "/login-complete/") {
		action = "complete"
	}
	if action == "" {
		return false
	}
	prefix := "/login-" + action + "/"
	name := strings.TrimPrefix(r.URL.Path, prefix)
	in, ok := s.cfg.Instances[name]
	if !ok || name == "" || strings.Contains(name, "/") || (in.Kind != KindChatGPT && in.Kind != KindAnthropic && in.Kind != KindAntigravity && in.Kind != KindCopilot) {
		writeError(w, 404, "unknown_credential", "no such credential")
		return true
	}
	if r.Method != http.MethodPost {
		writeError(w, 405, "method_not_allowed", "POST required")
		return true
	}
	if r.URL.RawQuery != "" {
		writeError(w, 400, "invalid_request", "query refused")
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	if action == "start" {
		var body map[string]json.RawMessage
		if !controlBody(r, &body, true) {
			writeError(w, 400, "invalid_request", "invalid request")
			return true
		}
		port, code, reason := loginRedirectPort(body, in.Kind)
		if code != "" {
			writeError(w, 400, code, reason)
			return true
		}
		if in.Kind == KindCopilot {
			s.startDeviceLogin(w, r, name, in)
		} else {
			s.startLogin(w, name, in, port)
		}
	} else {
		var body struct {
			Handle string `json:"handle"`
			Code   string `json:"code"`
		}
		if in.Kind == KindCopilot {
			if !controlBody(r, &body, false) || len(body.Handle) > 128 || body.Code != "" {
				writeError(w, 400, "invalid_request", "invalid request")
				return true
			}
			s.completeDeviceLogin(w, r, name, in, body.Handle)
			return true
		}
		if !controlBody(r, &body, false) || len(body.Handle) > 128 || len(body.Code) == 0 || len(body.Code) > 8192 {
			writeError(w, 400, "invalid_request", "invalid request")
			return true
		}
		s.completeLogin(w, r, name, in, body.Handle, body.Code)
	}
	return true
}

func loginRedirectPort(body map[string]json.RawMessage, kind string) (int, string, string) {
	raw, given := body["redirect_port"]
	if len(body) > 1 || len(body) == 1 && !given {
		return 0, "redirect_fixed", "only redirect_port may be given: the redirect's host and path are fixed"
	}
	if !given {
		return 0, "", ""
	}
	if kind != KindAntigravity {
		return 0, "redirect_unsupported", "this credential's provider pins its redirect"
	}
	var port int
	if bytes.ContainsAny(raw, ".eE") || json.Unmarshal(raw, &port) != nil || port < 1024 || port > 65535 {
		return 0, "invalid_redirect_port", "redirect_port must be an integer from 1024 to 65535"
	}
	return port, "", ""
}

func (s *Server) startLogin(w http.ResponseWriter, name string, in Instance, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending[name] != nil {
		writeError(w, 409, "operation_busy", "credential operation busy")
		return
	}
	c := s.cells[name]
	if c == nil {
		c = &cell{}
		s.cells[name] = c
	}
	if c.flight != nil {
		writeError(w, 409, "operation_busy", "credential operation busy")
		return
	}
	if !c.lastDone.IsZero() && s.Now().Sub(c.lastDone) < s.MinRefreshInterval {
		writeError(w, 429, "rate_limited", "credential operation paced")
		return
	}
	if err := s.mgr.BeginLogin(name); err != nil {
		s.writeOperationError(w, name, err)
		return
	}
	pkce, err := oauth.GeneratePKCE()
	if err != nil {
		s.mgr.CancelLogin(name)
		writeError(w, 503, "login_failed", "login failed")
		return
	}
	handle, err := loginNonce()
	if err != nil {
		s.mgr.CancelLogin(name)
		writeError(w, 503, "login_failed", "login failed")
		return
	}
	state, err := loginNonce()
	if err != nil {
		s.mgr.CancelLogin(name)
		writeError(w, 503, "login_failed", "login failed")
		return
	}
	pending := &remoteLogin{handle: handle, verifier: pkce.Verifier, state: state, redirect: oauth.AntigravityRedirect(port), expires: s.Now().Add(5 * time.Minute)}
	if s.pending == nil {
		s.pending = map[string]*remoteLogin{}
	}
	s.pending[name] = pending
	pending.timer = time.AfterFunc(5*time.Minute, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.pending[name] == pending && !pending.completing {
			delete(s.pending, name)
			s.mgr.CancelLogin(name)
		}
	})
	authorize := anthropicAuthorizeURL(pkce, state)
	switch in.Kind {
	case KindChatGPT:
		q := url.Values{"client_id": {oauth.ChatGPTClientID}, "redirect_uri": {oauth.ChatGPTRedirectURI}, "response_type": {"code"}, "scope": {oauth.ChatGPTScopes}, "code_challenge": {pkce.Challenge}, "code_challenge_method": {"S256"}, "state": {state}, "id_token_add_organizations": {"true"}, "codex_cli_simplified_flow": {"true"}, "originator": {"codex_cli_rs"}, "prompt": {"login"}}
		authorize = oauth.ChatGPTAuthorizeURL + "?" + q.Encode()
	case KindAntigravity:
		authorize = antigravityAuthorizeURL(pkce, state, pending.redirect)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"status": "started", "authorize_url": authorize, "handle": handle})
}

func (s *Server) completeLogin(w http.ResponseWriter, r *http.Request, name string, in Instance, handle, code string) {
	s.mu.Lock()
	pending := s.pending[name]
	if pending == nil || pending.completing || !s.Now().Before(pending.expires) || subtle.ConstantTimeCompare([]byte(handle), []byte(pending.handle)) != 1 {
		s.mu.Unlock()
		writeError(w, 400, "invalid_session", "login session invalid")
		return
	}
	state := ""
	switch in.Kind {
	case KindAnthropic:
		var found bool
		code, state, found = strings.Cut(strings.TrimSpace(code), "#")
		if !found || code == "" || state == "" || strings.ContainsAny(code+state, " \t\r\n\x00") || subtle.ConstantTimeCompare([]byte(state), []byte(pending.state)) != 1 {
			s.mu.Unlock()
			writeError(w, 400, "invalid_login", "login refused")
			return
		}
	case KindAntigravity:
		var ok bool
		if code, ok = antigravityCallbackCode(code, pending.state, pending.redirect); !ok {
			s.mu.Unlock()
			writeError(w, 400, "invalid_login", "login refused")
			return
		}
	}
	pending.completing = true
	pending.timer.Stop()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, name)
		s.cells[name].lastDone = s.Now()
		s.mgr.CancelLogin(name)
		s.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	var err error
	switch in.Kind {
	case KindAnthropic:
		err = s.mgr.CompleteAnthropicLogin(ctx, in.OAuthConfig(name), code, state, pending.verifier)
	case KindAntigravity:
		err = s.mgr.CompleteAntigravityLogin(ctx, in.OAuthConfig(name), code, pending.verifier, pending.redirect)
	default:
		err = s.mgr.CompleteChatGPTLogin(ctx, in.OAuthConfig(name), code, pending.verifier)
	}
	if err != nil {
		if errors.Is(err, oauth.ErrClientSecretRequired) {
			s.logger.Printf("cred: login %s refused: the Google OAuth client asks for its client secret", name)
		}
		s.writeOperationError(w, name, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "signed-in"})
}

func (s *Server) writeOperationError(w http.ResponseWriter, name string, err error) {
	if errors.Is(err, oauth.ErrOperationBusy) {
		writeError(w, 409, "operation_busy", "credential operation busy")
		return
	}
	s.writeCredentialFailure(w, name, err)
}

func (s *Server) beginRemoteRefresh(name string) (func(), bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending[name] != nil {
		return nil, false, oauth.ErrOperationBusy
	}
	c := s.cells[name]
	if c == nil {
		c = &cell{}
		s.cells[name] = c
	}
	if c.flight != nil {
		return nil, false, oauth.ErrOperationBusy
	}
	if !c.lastDone.IsZero() && s.Now().Sub(c.lastDone) < s.MinRefreshInterval {
		return func() {}, false, nil
	}
	c.flight = make(chan struct{})
	return func() { s.mu.Lock(); c.lastDone = s.Now(); close(c.flight); c.flight = nil; s.mu.Unlock() }, true, nil
}
