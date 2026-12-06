//go:build linux

package credserve

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

const maxMintedPerInstance = 256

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
	return in.Kind == KindExec || in.Kind == KindGitHubApp
}

func (in Instance) Stateless() bool { return in.stateless() }

func mintedKey(name string, narrow *appNarrowing) string {
	if narrow == nil {
		return name
	}
	return name + "\x00" + narrow.canonical
}

func mintedInstance(key string) string {
	name, _, _ := strings.Cut(key, "\x00")
	return name
}

func (s *Server) mint(name string, narrow *appNarrowing) (mintedToken, error) {
	if s.cfg.Instances[name].Kind == KindGitHubApp {
		return s.mintGitHubApp(name, narrow)
	}
	return s.runExec(name)
}

func (s *Server) mintedGet(name string, narrow *appNarrowing, force bool) (mintedToken, error) {
	key := mintedKey(name, narrow)
	s.mu.Lock()
	if s.minted.tokens == nil {
		s.minted = mintedState{tokens: map[string]mintedToken{}, flights: map[string]*mintedFlight{}, failedAt: map[string]time.Time{}, lastErr: map[string]error{}}
	}
	if t, ok := s.minted.tokens[key]; ok && !force && t.expires.Sub(s.Now()) >= serveFloor {
		s.mu.Unlock()
		return t, nil
	}
	if f := s.minted.flights[key]; f != nil {
		s.mu.Unlock()
		<-f.done
		return f.tok, f.err
	}
	if at, ok := s.minted.failedAt[key]; ok && s.Now().Sub(at) < s.MinRefreshInterval {
		err := s.minted.lastErr[key]
		s.mu.Unlock()
		return mintedToken{}, err
	}
	f := &mintedFlight{done: make(chan struct{})}
	s.minted.flights[key] = f
	s.mu.Unlock()

	f.tok, f.err = s.mint(name, narrow)

	s.mu.Lock()
	delete(s.minted.flights, key)
	if f.err == nil {
		s.pruneMintedLocked(name)
		s.minted.tokens[key] = f.tok
		delete(s.minted.failedAt, key)
		delete(s.minted.lastErr, key)
	} else {
		delete(s.minted.tokens, key)
		s.minted.failedAt[key] = s.Now()
		s.minted.lastErr[key] = f.err
	}
	close(f.done)
	s.mu.Unlock()
	return f.tok, f.err
}

func (s *Server) pruneMintedLocked(name string) {
	now := s.Now()
	var live []string
	for key, t := range s.minted.tokens {
		if mintedInstance(key) != name {
			continue
		}
		if t.expires.Sub(now) < serveFloor {
			delete(s.minted.tokens, key)
			continue
		}
		live = append(live, key)
	}
	for len(live) >= maxMintedPerInstance {
		soonest := 0
		for i, key := range live {
			if s.minted.tokens[key].expires.Before(s.minted.tokens[live[soonest]].expires) {
				soonest = i
			}
		}
		delete(s.minted.tokens, live[soonest])
		live = append(live[:soonest], live[soonest+1:]...)
	}
}

func (s *Server) answerMinted(w http.ResponseWriter, name string, narrow *appNarrowing) {
	t, err := s.mintedGet(name, narrow, false)
	if err != nil {
		s.writeMintFailure(w, name, err)
		return
	}
	s.clearStale(name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	var echo json.RawMessage
	if narrow != nil {
		echo = json.RawMessage(narrow.canonical)
	}
	_ = json.NewEncoder(w).Encode(struct {
		Name      string          `json:"name"`
		Token     string          `json:"token"`
		ExpiresAt int64           `json:"expires_at"`
		Narrow    json.RawMessage `json:"narrow,omitempty"`
	}{name, t.token, t.expires.Unix(), echo})
}

func (s *Server) refreshMinted(w http.ResponseWriter, name string, performed bool) {
	if _, err := s.mintedGet(name, nil, performed); err != nil {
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
	var latest time.Time
	for key, t := range s.minted.tokens {
		if mintedInstance(key) == name && t.expires.Sub(now) >= serveFloor && t.expires.After(latest) {
			latest = t.expires
		}
	}
	if !latest.IsZero() {
		st.State, st.ExpiresAt = stateOK, latest.Unix()
		return st
	}
	var err error
	var at time.Time
	for key, e := range s.minted.lastErr {
		if mintedInstance(key) == name && s.minted.failedAt[key].After(at) {
			err, at = e, s.minted.failedAt[key]
		}
	}
	switch {
	case errors.Is(err, errExecSignIn):
		st.State, st.Reason = stateStale, reasonSignIn
	case err != nil:
		st.State, st.Reason = stateFailing, err.Error()
	default:
		st.State = stateUnminted
	}
	return st
}
