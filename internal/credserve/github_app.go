//go:build linux

package credserve

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	KindGitHubApp       = "github-app"
	DefaultGitHubAPIURL = "https://api.github.com"

	githubAPIVersion   = "2022-11-28"
	maxAppKeyFile      = 16 << 10
	maxGitHubAnswer    = 64 << 10
	appJWTBackdate     = 60 * time.Second
	appJWTLife         = 540 * time.Second
	githubAppMintLimit = 30 * time.Second
)

var (
	errAppKey       = errors.New("github app key unreadable")
	errAppRefused   = errors.New("github refused the app: check the key, the app id and the installation")
	errAppTransient = errors.New("github app token mint failed")
	errAppOvergrant = errors.New("github granted more than the instance asks for")

	appIDRE          = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	appPermissionRE  = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)
	appRepositoryRE  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	appPermissionLvl = map[string]int{"read": 1, "write": 2, "admin": 3}
)

func (in Instance) hasGitHubAppFields() bool {
	return in.AppID != "" || in.InstallationID != "" || in.KeyFile != "" || len(in.Permissions) > 0 || len(in.Repositories) > 0 || in.APIURL != ""
}

func (in Instance) githubAppDefaults() Instance {
	if in.APIURL == "" {
		in.APIURL = DefaultGitHubAPIURL
	}
	in.APIURL = strings.TrimRight(in.APIURL, "/")
	return in
}

func (in Instance) validateGitHubApp(name string) error {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("cred config: instance %s: "+format, append([]any{name}, a...)...)
	}
	if in.AuthorizeURL != "" || in.TokenURL != "" || in.RedirectURI != "" || in.ClientID != "" || in.Scopes != "" || in.DeviceURL != "" || in.GitHubTokenURL != "" || in.ClientSecretFile != "" || len(in.Command) > 0 || in.Timeout != "" {
		return fail("kind %q takes app_id, installation_id, key_file, permissions, repositories and api_url only", KindGitHubApp)
	}
	if !appIDRE.MatchString(in.AppID) {
		return fail("app_id %q is not a GitHub App id", in.AppID)
	}
	if !appIDRE.MatchString(in.InstallationID) {
		return fail("installation_id %q is not an installation id", in.InstallationID)
	}
	if !filepath.IsAbs(in.KeyFile) {
		return fail("key_file must be an absolute path")
	}
	if !in.Exclusive {
		return fail("exclusive = true is required: an App token goes only to the gateway that applies it")
	}
	if len(in.Permissions) == 0 {
		return fail("permissions is required: a token asks for exactly what it needs")
	}
	for perm, level := range in.Permissions {
		if !appPermissionRE.MatchString(perm) {
			return fail("permission %q is not a permission name", perm)
		}
		if level != "read" && level != "write" {
			return fail("permission %s: %q must be read or write", perm, level)
		}
	}
	seen := map[string]bool{}
	for _, r := range in.Repositories {
		if !appRepositoryRE.MatchString(r) || r == "." || r == ".." {
			return fail("repository %q is not a repository name", r)
		}
		if seen[strings.ToLower(r)] {
			return fail("repository %q is listed twice", r)
		}
		seen[strings.ToLower(r)] = true
	}
	if err := checkHTTPS(in.APIURL); err != nil {
		return fail("api_url: %v", err)
	}
	if strings.ContainsAny(in.APIURL, "?#") {
		return fail("api_url %q carries a query or fragment", in.APIURL)
	}
	return nil
}

func (s *Server) mintClient() *http.Client {
	if s.MintClient != nil {
		return s.MintClient
	}
	return FencedClient(s.cfg.EgressHosts(), nil)
}

func (s *Server) mintGitHubApp(name string, narrow *appNarrowing) (mintedToken, error) {
	in := s.cfg.Instances[name]
	asked := appNarrowing{Permissions: in.Permissions, Repositories: in.Repositories}
	if narrow != nil {
		asked = *narrow
	}
	key, err := readAppKey(in.KeyFile)
	if err != nil {
		s.logger.Printf("cred: %s: %v", name, err)
		return mintedToken{}, errAppKey
	}
	now := s.Now()
	jwt, err := appJWT(key, in.AppID, now)
	if err != nil {
		s.logger.Printf("cred: %s: could not sign the app token request", name)
		return mintedToken{}, errAppKey
	}
	raw, _ := json.Marshal(asked)
	ctx, cancel := context.WithTimeout(context.Background(), githubAppMintLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, in.APIURL+"/app/installations/"+in.InstallationID+"/access_tokens", bytes.NewReader(raw))
	if err != nil {
		return mintedToken{}, errAppTransient
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "hush-cred")
	res, err := s.mintClient().Do(req)
	if err != nil {
		s.logger.Printf("cred: %s: github unreachable", name)
		return mintedToken{}, errAppTransient
	}
	defer res.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(res.Body, maxGitHubAnswer))
	reqID := res.Header.Get("X-GitHub-Request-Id")
	switch {
	case res.StatusCode == http.StatusCreated:
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusUnprocessableEntity:
		s.logger.Printf("cred: %s: github answered %d (request %s)", name, res.StatusCode, reqID)
		return mintedToken{}, errAppRefused
	default:
		s.logger.Printf("cred: %s: github answered %d (request %s)", name, res.StatusCode, reqID)
		return mintedToken{}, errAppTransient
	}
	var doc struct {
		Token        string            `json:"token"`
		ExpiresAt    string            `json:"expires_at"`
		Permissions  map[string]string `json:"permissions"`
		Selection    string            `json:"repository_selection"`
		Repositories []struct {
			Name string `json:"name"`
		} `json:"repositories"`
	}
	if json.Unmarshal(answer, &doc) != nil || doc.Token == "" {
		s.logger.Printf("cred: %s: github answered 201 without a token (request %s)", name, reqID)
		return mintedToken{}, errAppTransient
	}
	exp, err := time.Parse(time.RFC3339, doc.ExpiresAt)
	if err != nil || exp.Sub(s.Now()) < serveFloor {
		s.logger.Printf("cred: %s: github answered a token without a usable expiry (request %s)", name, reqID)
		return mintedToken{}, errAppTransient
	}
	if extra := overgranted(asked.Permissions, doc.Permissions); len(extra) > 0 {
		s.logger.Printf("cred: %s: REFUSED a token granting %s beyond the asked permissions (request %s)", name, strings.Join(extra, ", "), reqID)
		return mintedToken{}, errAppOvergrant
	}
	if len(asked.Repositories) > 0 {
		want := map[string]bool{}
		for _, r := range asked.Repositories {
			want[strings.ToLower(r)] = true
		}
		wide := doc.Selection != "selected"
		for _, r := range doc.Repositories {
			if !want[strings.ToLower(r.Name)] {
				wide = true
			}
		}
		if wide {
			s.logger.Printf("cred: %s: REFUSED a token reaching repositories beyond the asked ones (request %s)", name, reqID)
			return mintedToken{}, errAppOvergrant
		}
	}
	s.logger.Printf("cred: %s: minted an installation token until %s (request %s)", name, exp.UTC().Format(time.RFC3339), reqID)
	return mintedToken{token: doc.Token, expires: exp}, nil
}

func overgranted(asked, got map[string]string) []string {
	var extra []string
	for perm, level := range got {
		limit := appPermissionLvl[asked[perm]]
		if perm == "metadata" && limit == 0 {
			limit = appPermissionLvl["read"]
		}
		if lvl, ok := appPermissionLvl[level]; !ok || lvl > limit {
			extra = append(extra, perm+"="+level)
		}
	}
	sort.Strings(extra)
	return extra
}

func appJWT(key *rsa.PrivateKey, appID string, now time.Time) (string, error) {
	id, err := strconv.ParseInt(appID, 10, 64)
	if err != nil {
		return "", err
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(struct {
		IssuedAt  int64 `json:"iat"`
		ExpiresAt int64 `json:"exp"`
		Issuer    int64 `json:"iss"`
	}{now.Add(-appJWTBackdate).Unix(), now.Add(appJWTLife).Unix(), id})
	if err != nil {
		return "", err
	}
	signing := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func readAppKey(path string) (*rsa.PrivateKey, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("app key file: the path is not absolute")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("app key file: cannot open " + path)
	}
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, errors.New("app key file: " + path + " is not a regular file")
	}
	if st.Uid != uint32(os.Geteuid()) && st.Uid != 0 {
		return nil, errors.New("app key file: " + path + " belongs to another user")
	}
	if st.Mode&0o027 != 0 {
		return nil, errors.New("app key file: " + path + " is writable by its group or open to others (want 0400, 0440 or 0600)")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAppKeyFile+1))
	if err != nil {
		return nil, errors.New("app key file: cannot read " + path)
	}
	defer clear(raw)
	if len(raw) > maxAppKeyFile {
		return nil, errors.New("app key file: " + path + " is larger than 16 KiB")
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("app key file: " + path + " holds no PEM block")
	}
	defer clear(block.Bytes)
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("app key file: " + path + " is not an RSA private key")
		}
		return k, nil
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("app key file: " + path + " is not a private key")
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("app key file: " + path + " is not an RSA key")
		}
		return rk, nil
	}
	return nil, errors.New("app key file: " + path + " holds a " + block.Type + ", not a private key")
}

const (
	maxNarrowBytes        = 8 << 10
	maxNarrowRepositories = 500
)

type appNarrowing struct {
	Permissions  map[string]string `json:"permissions"`
	Repositories []string          `json:"repositories,omitempty"`
	canonical    string
}

type narrowError struct {
	status int
	code   string
	reason string
}

func (e *narrowError) Error() string { return e.reason }

func invalidNarrow(format string, a ...any) *narrowError {
	return &narrowError{http.StatusBadRequest, "invalid_narrow", fmt.Sprintf(format, a...)}
}

func exceedsCeiling(format string, a ...any) *narrowError {
	return &narrowError{http.StatusForbidden, "narrow_exceeds_ceiling", fmt.Sprintf(format, a...)}
}

func parseNarrow(raw string, in Instance) (*appNarrowing, *narrowError) {
	if len(raw) > maxNarrowBytes {
		return nil, invalidNarrow("narrow is longer than %d bytes", maxNarrowBytes)
	}
	if key := repeatedKey(json.NewDecoder(strings.NewReader(raw))); key != "" {
		return nil, invalidNarrow("narrow names %q twice", key)
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var n appNarrowing
	if err := dec.Decode(&n); err != nil {
		return nil, invalidNarrow("narrow is not {\"permissions\": {...}, \"repositories\": [...]}")
	}
	if dec.More() {
		return nil, invalidNarrow("narrow holds more than one JSON value")
	}
	if len(n.Permissions) == 0 {
		return nil, invalidNarrow("narrow asks for no permission")
	}
	for perm, level := range n.Permissions {
		if !appPermissionRE.MatchString(perm) || (level != "read" && level != "write") {
			return nil, invalidNarrow("permission %q: %q is not read or write on a permission name", perm, level)
		}
		limit := appPermissionLvl[in.Permissions[perm]]
		if perm == "metadata" && limit == 0 {
			limit = appPermissionLvl["read"]
		}
		if appPermissionLvl[level] > limit {
			return nil, exceedsCeiling("%s=%s is beyond this instance's permissions", perm, level)
		}
	}
	if len(n.Repositories) > maxNarrowRepositories {
		return nil, invalidNarrow("narrow names more than %d repositories", maxNarrowRepositories)
	}
	ceiling := map[string]bool{}
	for _, r := range in.Repositories {
		ceiling[strings.ToLower(r)] = true
	}
	seen := map[string]bool{}
	for _, r := range n.Repositories {
		if !appRepositoryRE.MatchString(r) || r == "." || r == ".." {
			return nil, invalidNarrow("repository %q is not a repository name", r)
		}
		if seen[strings.ToLower(r)] {
			return nil, invalidNarrow("repository %q is named twice", r)
		}
		seen[strings.ToLower(r)] = true
		if len(ceiling) > 0 && !ceiling[strings.ToLower(r)] {
			return nil, exceedsCeiling("repository %q is beyond this instance's repositories", r)
		}
	}
	sort.Strings(n.Repositories)
	canon, _ := json.Marshal(n)
	n.canonical = string(canon)
	return &n, nil
}

func (s *Server) narrowing(r *http.Request, name string) (*appNarrowing, *narrowError) {
	in, ok := s.cfg.Instances[name]
	if !ok {
		return nil, nil
	}
	q := r.URL.Query()
	raw, has := q["narrow"]
	for key := range q {
		if key != "narrow" {
			return nil, &narrowError{http.StatusBadRequest, "invalid_request", fmt.Sprintf("unknown query parameter %q", key)}
		}
	}
	if in.Kind != KindGitHubApp {
		if has {
			return nil, &narrowError{http.StatusBadRequest, "narrow_unsupported", "kind " + in.Kind + " cannot narrow a token"}
		}
		return nil, nil
	}
	if !has {
		return nil, nil
	}
	if len(raw) != 1 {
		return nil, invalidNarrow("narrow given more than once")
	}
	return parseNarrow(raw[0], in)
}

func (s *Server) answerCred(w http.ResponseWriter, r *http.Request, name string) {
	narrow, nerr := s.narrowing(r, name)
	if nerr != nil {
		s.logger.Printf("cred: REFUSED a narrowing of %s: %s", name, nerr.reason)
		writeError(w, nerr.status, nerr.code, nerr.reason)
		return
	}
	if narrow != nil {
		s.answerMinted(w, name, narrow)
		return
	}
	s.answer(w, name)
}

func repeatedKey(dec *json.Decoder) string {
	tok, err := dec.Token()
	if err != nil {
		return ""
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return ""
			}
			key, _ := k.(string)
			if seen[key] {
				return key
			}
			seen[key] = true
			if r := repeatedKey(dec); r != "" {
				return r
			}
		}
		dec.Token()
	case json.Delim('['):
		for dec.More() {
			if r := repeatedKey(dec); r != "" {
				return r
			}
		}
		dec.Token()
	}
	return ""
}
