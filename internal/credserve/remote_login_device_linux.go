//go:build linux

package credserve

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jack-work/hush/internal/oauth"
)

func (s *Server) devicePoller(in Instance) *oauth.DevicePoller {
	p := oauth.NewDevicePoller(s.mgr.Cooldowns(), s.loginClient(), in.GitHubTokenURL, in.ClientID)
	p.Now = s.Now
	return p
}

func (s *Server) loginClient() *http.Client {
	if s.LoginClient != nil {
		return s.LoginClient
	}
	return FencedClient(s.cfg.EgressHosts(), nil)
}

func (s *Server) startDeviceLogin(w http.ResponseWriter, r *http.Request, name string, in Instance) {
	s.mu.Lock()
	if s.pending[name] != nil {
		s.mu.Unlock()
		writeError(w, 409, "operation_busy", "credential operation busy")
		return
	}
	c := s.cells[name]
	if c == nil {
		c = &cell{}
		s.cells[name] = c
	}
	if c.flight != nil {
		s.mu.Unlock()
		writeError(w, 409, "operation_busy", "credential operation busy")
		return
	}
	if !c.lastDone.IsZero() && s.Now().Sub(c.lastDone) < s.MinRefreshInterval {
		s.mu.Unlock()
		writeError(w, 429, "rate_limited", "credential operation paced")
		return
	}
	if err := s.mgr.Cooldowns().Check(in.TokenURL); err != nil {
		s.mu.Unlock()
		s.writeOperationError(w, name, err)
		return
	}
	if err := s.mgr.BeginLogin(name); err != nil {
		s.mu.Unlock()
		s.writeOperationError(w, name, err)
		return
	}
	handle, err := oauth.Nonce()
	if err != nil {
		s.mgr.CancelLogin(name)
		s.mu.Unlock()
		writeError(w, 503, "login_failed", "login failed")
		return
	}
	// Reserve the slot before the network call, so a second start is refused.
	pending := &remoteLogin{handle: handle, completing: true}
	if s.pending == nil {
		s.pending = map[string]*remoteLogin{}
	}
	s.pending[name] = pending
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	da, err := s.devicePoller(in).Start(ctx, in.DeviceURL, in.Scopes)
	if err != nil || da.DeviceCode == "" || da.UserCode == "" || da.VerificationURI == "" {
		s.mu.Lock()
		delete(s.pending, name)
		s.mgr.CancelLogin(name)
		s.mu.Unlock()
		s.logger.Printf("cred: %s: device code request failed", name)
		var cooling *oauth.CoolingError
		if errors.As(err, &cooling) {
			s.writeCredentialFailure(w, name, err)
			return
		}
		writeError(w, 502, "login_failed", "device code request failed")
		return
	}
	expires := da.Stops()

	s.mu.Lock()
	pending.device = da
	pending.expires = expires
	pending.completing = false
	pending.timer = time.AfterFunc(expires.Sub(s.Now()), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.pending[name] == pending && !pending.completing {
			delete(s.pending, name)
			s.mgr.CancelLogin(name)
		}
	})
	s.mu.Unlock()

	s.logger.Printf("cred: %s: remote device sign-in started", name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":           "started",
		"handle":           handle,
		"verification_uri": da.VerificationURI,
		"user_code":        da.UserCode,
		"expires_in":       int(expires.Sub(s.Now()).Seconds()),
	})
}

func (s *Server) completeDeviceLogin(w http.ResponseWriter, r *http.Request, name string, in Instance, handle string) {
	s.mu.Lock()
	pending := s.pending[name]
	if pending == nil || pending.device == nil || subtle.ConstantTimeCompare([]byte(handle), []byte(pending.handle)) != 1 {
		s.mu.Unlock()
		writeError(w, 400, "invalid_handle", "no sign-in with that handle")
		return
	}
	if pending.completing {
		s.mu.Unlock()
		writeError(w, 409, "operation_busy", "credential operation busy")
		return
	}
	if !s.Now().Before(pending.expires) {
		s.endDeviceLoginLocked(name, pending)
		s.mgr.CancelLogin(name)
		s.mu.Unlock()
		writeError(w, 400, "login_expired", "the device code expired")
		return
	}
	pending.completing = true
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	gh, err := s.devicePoller(in).Once(ctx, pending.device)
	if errors.Is(err, oauth.ErrDevicePending) {
		next := pending.device.NextPoll()
		s.mu.Lock()
		pending.completing = false
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending", "next_poll_in": max(int(next.Sub(s.Now()).Seconds()), 0), "expires_in": max(int(pending.expires.Sub(s.Now()).Seconds()), 0)})
		return
	}

	s.mu.Lock()
	s.endDeviceLoginLocked(name, pending)
	s.mu.Unlock()
	if err != nil {
		s.mgr.CancelLogin(name)
	}
	cooling, cooled := oauth.EndpointWait(err)
	switch {
	case errors.Is(err, oauth.ErrDeviceExpired), errors.Is(err, oauth.ErrDeviceStopped):
		writeError(w, 400, "login_expired", "the device code expired")
		return
	case errors.Is(err, oauth.ErrDeviceDenied):
		s.logger.Printf("cred: %s: remote device sign-in denied", name)
		writeError(w, 400, "invalid_login", "the sign-in was denied")
		return
	case cooled:
		s.logger.Printf("cred: %s: remote device sign-in ended by the token endpoint's wait", name)
		writeError(w, http.StatusServiceUnavailable, "endpoint_cooling", cooling.Error())
		return
	case err != nil:
		s.logger.Printf("cred: %s: remote device sign-in failed", name)
		writeError(w, 400, "invalid_login", "the sign-in failed")
		return
	}
	// Register persists the GitHub token and mints the first Copilot token,
	// as a terminal login does; the reservation keeps refreshes out meanwhile.
	err = s.mgr.Register(in.OAuthConfig(name), oauth.Tokens{RefreshToken: gh.AccessToken})
	s.mgr.CancelLogin(name)
	if err != nil {
		s.logger.Printf("cred: %s: remote device sign-in could not be stored", name)
		s.writeOperationError(w, name, err)
		return
	}
	s.logger.Printf("cred: %s: remote device sign-in complete", name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "signed-in"})
}

// endDeviceLoginLocked drops a pending device sign-in; the caller holds s.mu
// and releases the manager's login reservation (after storing the token, on
// success).
func (s *Server) endDeviceLoginLocked(name string, pending *remoteLogin) {
	if pending.timer != nil {
		pending.timer.Stop()
	}
	if s.pending[name] == pending {
		delete(s.pending, name)
	}
	if c := s.cells[name]; c != nil {
		c.lastDone = s.Now()
	}
}
