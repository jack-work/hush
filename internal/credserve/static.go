//go:build linux

package credserve

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/jack-work/hush/internal/secrets"
)

const (
	defaultStaticLease = 15 * time.Minute
	minStaticLease     = time.Minute
	maxStaticLease     = 24 * time.Hour
	maxSecretLen       = 8 << 10
)

var (
	errSecretMissing    = errors.New("no secret has been put")
	errSecretUnreadable = errors.New("the stored secret does not open")
)

func (in Instance) validateStatic(name string) error {
	if in.AuthorizeURL != "" || in.TokenURL != "" || in.RedirectURI != "" || in.ClientID != "" || in.Scopes != "" || in.DeviceURL != "" || in.GitHubTokenURL != "" || in.ClientSecretFile != "" || len(in.Command) > 0 || in.Timeout != "" {
		return fmt.Errorf("cred config: instance %s: kind %q takes lease only", name, KindStatic)
	}
	if _, err := in.staticLease(); err != nil {
		return fmt.Errorf("cred config: instance %s: %v", name, err)
	}
	if !in.Exclusive {
		return fmt.Errorf("cred config: instance %s: kind %q requires exclusive = true: a static key goes only to the principals that name it", name, KindStatic)
	}
	return nil
}

func (in Instance) staticLease() (time.Duration, error) {
	if in.Lease == "" {
		return defaultStaticLease, nil
	}
	d, err := time.ParseDuration(in.Lease)
	if err != nil || d < minStaticLease || d > maxStaticLease {
		return 0, fmt.Errorf("lease %q must be a duration in [%s, %s]", in.Lease, minStaticLease, maxStaticLease)
	}
	return d, nil
}

func (s *Server) SetSecretDir(dir string, ids []age.Identity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secretDir, s.secretIDs = dir, ids
}

func validSecret(v string) bool {
	if len(v) == 0 || len(v) > maxSecretLen {
		return false
	}
	for _, c := range []byte(v) {
		if c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

func (s *Server) readSecret(name string) (string, error) {
	s.mu.Lock()
	dir, ids := s.secretDir, s.secretIDs
	s.mu.Unlock()
	if dir == "" {
		return "", errSecretMissing
	}
	data, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return "", errSecretMissing
	}
	if err != nil {
		return "", errSecretUnreadable
	}
	v, err := secrets.DecryptValue(strings.TrimSpace(string(data)), ids)
	if err != nil || !validSecret(v) {
		return "", errSecretUnreadable
	}
	return v, nil
}

func (s *Server) storeSecret(name, value string) (err error) {
	s.mu.Lock()
	dir := s.secretDir
	s.mu.Unlock()
	if dir == "" {
		return errors.New("no secret directory")
	}
	sealed, err := secrets.EncryptValue(value, s.cfg.RecipientKey())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(0o600); err == nil {
		if _, err = tmp.WriteString(sealed + "\n"); err == nil {
			err = tmp.Sync()
		}
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *Server) secretRoute(w http.ResponseWriter, r *http.Request) bool {
	name, found := strings.CutPrefix(r.URL.Path, "/secret/")
	if !found {
		return false
	}
	if in, ok := s.cfg.Instances[name]; !ok || in.Kind != KindStatic {
		writeError(w, http.StatusNotFound, "unknown_credential", "no such static credential")
		return true
	}
	if r.Method != http.MethodPut {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "PUT only")
		return true
	}
	var body struct {
		Secret string `json:"secret"`
	}
	if r.URL.RawQuery != "" || !controlBody(r, &body, false) || !validSecret(body.Secret) {
		writeError(w, http.StatusBadRequest, "invalid_request", "want {\"secret\": \"...\"}: 1 to 8192 printable ASCII bytes, no spaces")
		return true
	}
	if err := s.storeSecret(name, body.Secret); err != nil {
		s.logger.Printf("cred: %s: secret not stored", name)
		writeError(w, http.StatusInternalServerError, "store_failed", "the secret was not stored")
		return true
	}
	uid := "-"
	if u, ok := r.Context().Value(peerKey{}).(uint32); ok {
		uid = fmt.Sprint(u)
	}
	s.logger.Printf("cred: %s: secret put by uid %s", name, uid)
	s.clearStale(name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]bool{"stored": true})
	return true
}

func (s *Server) answerStatic(w http.ResponseWriter, name string) {
	secret, err := s.readSecret(name)
	if errors.Is(err, errSecretMissing) {
		s.writeStale(w, name)
		return
	}
	if err != nil {
		s.logger.Printf("cred: %s: %v", name, err)
		writeError(w, http.StatusServiceUnavailable, "secret_unreadable", errSecretUnreadable.Error())
		return
	}
	lease, _ := s.cfg.Instances[name].staticLease()
	s.clearStale(name)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Name      string `json:"name"`
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}{name, secret, s.Now().Add(lease).Unix()})
}

func (s *Server) refreshStatic(w http.ResponseWriter, name string) {
	_, err := s.readSecret(name)
	if errors.Is(err, errSecretMissing) {
		s.writeStale(w, name)
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "secret_unreadable", errSecretUnreadable.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"ready": true, "refreshed": false})
}

func (s *Server) staticStatus(name string, st credStatus) credStatus {
	switch _, err := s.readSecret(name); {
	case errors.Is(err, errSecretMissing):
		st.State = stateUnminted
	case err != nil:
		st.State, st.Reason = stateFailing, errSecretUnreadable.Error()
	default:
		st.State = stateOK
	}
	return st
}
