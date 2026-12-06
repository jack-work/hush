//go:build linux

package credserve

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

type mintedToken struct {
	token   string
	expires time.Time
}

type mintedFlight struct {
	done chan struct{}
	tok  mintedToken
	err  error
}

type mintedState struct {
	tokens   map[string]mintedToken
	flights  map[string]*mintedFlight
	failedAt map[string]time.Time
	lastErr  map[string]error
}

func (in Instance) stateless() bool {
	return in.Kind == KindExec
}

func (s *Server) mint(name string) (mintedToken, error) {
	return s.runExec(name)
}

func (s *Server) mintedGet(name string, force bool) (mintedToken, error) {
	s.mu.Lock()
	if s.minted.tokens == nil {
		s.minted = mintedState{tokens: map[string]mintedToken{}, flights: map[string]*mintedFlight{}, failedAt: map[string]time.Time{}, lastErr: map[string]error{}}
	}
	if t, ok := s.minted.tokens[name]; ok && !force && t.expires.Sub(s.Now()) >= serveFloor {
		s.mu.Unlock()
		return t, nil
	}
	if f := s.minted.flights[name]; f != nil {
		s.mu.Unlock()
		<-f.done
		return f.tok, f.err
	}
	if at, ok := s.minted.failedAt[name]; ok && s.Now().Sub(at) < s.MinRefreshInterval {
		err := s.minted.lastErr[name]
		s.mu.Unlock()
		return mintedToken{}, err
	}
	f := &mintedFlight{done: make(chan struct{})}
	s.minted.flights[name] = f
	s.mu.Unlock()

	f.tok, f.err = s.mint(name)

	s.mu.Lock()
	delete(s.minted.flights, name)
	if f.err == nil {
		s.minted.tokens[name] = f.tok
		delete(s.minted.failedAt, name)
		delete(s.minted.lastErr, name)
	} else {
		delete(s.minted.tokens, name)
		s.minted.failedAt[name] = s.Now()
		s.minted.lastErr[name] = f.err
	}
	close(f.done)
	s.mu.Unlock()
	return f.tok, f.err
}

func (s *Server) answerMinted(w http.ResponseWriter, name string) {
	t, err := s.mintedGet(name, false)
	if err != nil {
		s.writeMintFailure(w, name, err)
		return
	}
	s.clearStale(name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Name      string `json:"name"`
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}{name, t.token, t.expires.Unix()})
}

func (s *Server) refreshMinted(w http.ResponseWriter, name string, performed bool) {
	if _, err := s.mintedGet(name, performed); err != nil {
		s.writeMintFailure(w, name, err)
		return
	}
	s.clearStale(name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"ready": true, "refreshed": performed})
}

func (s *Server) writeMintFailure(w http.ResponseWriter, name string, err error) {
	if errors.Is(err, errExecSignIn) {
		s.writeStale(w, name)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "transient", "name": name, "reason": err.Error()})
}

func (s *Server) mintedStatus(name string, st credStatus, now time.Time) credStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.minted.tokens[name]; ok && t.expires.Sub(now) >= serveFloor {
		st.State, st.ExpiresAt = stateOK, t.expires.Unix()
		return st
	}
	switch err := s.minted.lastErr[name]; {
	case errors.Is(err, errExecSignIn):
		st.State, st.Reason = stateStale, reasonSignIn
	case err != nil:
		st.State, st.Reason = stateFailing, err.Error()
	default:
		st.State = stateUnminted
	}
	return st
}
