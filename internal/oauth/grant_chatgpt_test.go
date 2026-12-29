package oauth

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"filippo.io/age"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func chatGPTJWT(account string) string {
	raw, _ := json.Marshal(map[string]any{"exp": time.Now().Add(time.Hour).Unix(), "https://api.openai.com/auth": map[string]string{"chatgpt_account_id": account}})
	return "header." + base64.RawURLEncoding.EncodeToString(raw) + ".signature"
}
func chatGPTConfig() Config {
	return Config{Name: "chatgpt-main", Grant: GrantChatGPT, TokenURL: ChatGPTTokenURL, AuthorizeURL: ChatGPTAuthorizeURL, ClientID: ChatGPTClientID, RedirectURI: ChatGPTRedirectURI, Scopes: ChatGPTScopes}
}
func chatGPTSeed() Tokens {
	return Tokens{AccessToken: chatGPTJWT("account_1"), RefreshToken: "refresh-seed", ExpiresIn: 3600, Metadata: map[string]string{"account_id": "account_1"}}
}

type rewriteRoundTrip struct {
	target *url.URL
	next   http.RoundTripper
	t      *testing.T
}

func (r rewriteRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != ChatGPTTokenURL {
		r.t.Errorf("token URL not pinned")
	}
	clone := req.Clone(req.Context())
	u := *req.URL
	u.Scheme = r.target.Scheme
	u.Host = r.target.Host
	clone.URL = &u
	return r.next.RoundTrip(clone)
}

func TestChatGPTRefreshRotationTupleAndRestart(t *testing.T) {
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	cfg := chatGPTConfig()
	if err := m.Register(cfg, chatGPTSeed()); err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := posts.Add(1)
		r.ParseForm()
		expected := "refresh-seed"
		if n > 1 {
			expected = fmt.Sprintf("refresh-%d", n-1)
		}
		if r.Form.Get("refresh_token") != expected || r.Form.Get("client_id") != ChatGPTClientID {
			t.Error("wrong refresh chain")
		}
		if n == 1 {
			close(entered)
			<-release
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": chatGPTJWT("account_1"), "refresh_token": fmt.Sprintf("refresh-%d", n), "expires_in": 3600})
	}))
	defer server.Close()
	target, _ := url.Parse(server.URL)
	client := server.Client()
	client.Transport = rewriteRoundTrip{target, client.Transport, t}
	m.SetHTTPClient(client)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := m.Refresh(cfg.Name); err != nil {
				t.Error(err)
			}
		})
	}
	<-entered
	close(release)
	wg.Wait()
	if posts.Load() != 1 {
		t.Fatalf("refresh raced %d times", posts.Load())
	}
	lease, err := m.Lease(cfg.Name)
	if err != nil || lease.AccountID != "account_1" || lease.AccessToken == "" {
		t.Fatal("tuple publication lost account")
	}
	m.Stop()
	next := newTestManager(t, dir, key)
	next.SetHTTPClient(client)
	if err := next.Adopt(cfg.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := next.Refresh(cfg.Name); err != nil {
		t.Fatal(err)
	}
	if posts.Load() != 2 {
		t.Fatal("restart did not rotate successor")
	}
}

func TestChatGPTTokenFailuresNeverEchoSecrets(t *testing.T) {
	for _, body := range []string{`{"error":"TOKEN_CANARY","error_description":"refresh-seed callback_code id_token access_token"}`, `{"access_token":"TOKEN_CANARY","refresh_token":"refresh-seed"}`, `<html>TOKEN_CANARY</html>`} {
		_, err := grants[GrantChatGPT].Mint(context.Background(), fakeDoer{status: 400, body: body}.client(), chatGPTConfig(), "refresh-seed")
		if err == nil || strings.Contains(err.Error(), "TOKEN_CANARY") || strings.Contains(err.Error(), "refresh-seed") {
			t.Fatalf("unsafe token error %v", err)
		}
	}
}

func TestChatGPTRefusalsAreClassifiedByStatusAndCode(t *testing.T) {
	for _, tc := range []struct {
		status    int
		body      string
		permanent bool
	}{
		{400, `{"error":"invalid_grant"}`, true},
		{401, `<html>TOKEN_CANARY</html>`, false},
		{401, `{"error":"invalid_client"}`, true},
		{401, `{"error":{"message":"TOKEN_CANARY","type":"invalid_request_error","code":"refresh_token_expired"}}`, true},
		{401, `{"error":{"code":"refresh_token_reused"}}`, true},
		{401, `{"error":{"code":"refresh_token_invalidated"}}`, true},
		{400, `{"error":{"code":"refresh_token_expired"}}`, true},
		{400, `{"error":{"code":"refresh_token_reused"}}`, true},
		{429, `{"error":"rate_limit_exceeded"}`, false},
		{503, `TOKEN_CANARY`, false},
		{400, `{"error":"temporarily_unavailable"}`, false},
		{400, `{"error":"slow_down"}`, false},
	} {
		_, err := grants[GrantChatGPT].Mint(context.Background(), fakeDoer{status: tc.status, body: tc.body}.client(), chatGPTConfig(), "refresh-seed")
		if err == nil || errors.Is(err, ErrRefreshPermanent) != tc.permanent || errors.Is(err, ErrRefreshTransient) == tc.permanent {
			t.Fatalf("%d %q: err %v, permanent want %v", tc.status, tc.body, err, tc.permanent)
		}
	}
}

func TestChatGPTRejectsAccountChangesAndKeepsAnUnsavedSuccessor(t *testing.T) {
	for _, mode := range []string{"account", "persist"} {
		t.Run(mode, func(t *testing.T) {
			dir, key := t.TempDir(), newTestKey(t)
			m := newTestManager(t, dir, key)
			var logs bytes.Buffer
			m.logger = log.New(&logs, "", 0)
			cfg := chatGPTConfig()
			seed := chatGPTSeed()
			if err := m.Register(cfg, seed); err != nil {
				t.Fatal(err)
			}
			account := "account_1"
			if mode == "account" {
				account = "other"
			}
			if mode == "persist" {
				if err := os.Rename(m.oauthDir(), m.oauthDir()+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(m.oauthDir(), []byte("blocked"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			raw, _ := json.Marshal(map[string]any{"access_token": chatGPTJWT(account), "refresh_token": "successor-secret", "expires_in": 3600})
			m.httpClient = fakeDoer{status: 200, body: string(raw)}.client()
			_, err := m.Refresh(cfg.Name)
			got, _ := m.Lease(cfg.Name)
			if mode == "persist" {
				if err != nil || got.AccessToken != chatGPTJWT(account) || m.lookup(cfg.Name).tokens.Load().refresh != "successor-secret" {
					t.Fatal("the only live tokens were thrown away")
				}
			} else if err == nil {
				t.Fatal("invalid successor published")
			} else if got.AccessToken != seed.AccessToken || got.AccountID != "account_1" || m.lookup(cfg.Name).tokens.Load().refresh != seed.RefreshToken {
				t.Fatal("old tuple replaced")
			}
			if strings.Contains(logs.String(), "successor-secret") {
				t.Fatal("secret logged")
			}
		})
	}
}

func TestChatGPTRegistrationRejectsUnsafeConfiguration(t *testing.T) {
	seed := chatGPTSeed()
	cfg := chatGPTConfig()
	cfg.TokenURL = "https://other.invalid/token"
	if grants[GrantChatGPT].Validate(cfg, seed) == nil {
		t.Fatal("unpinned endpoint")
	}
	cfg = chatGPTConfig()
	seed.Metadata["account_id"] = "wrong"
	if grants[GrantChatGPT].Validate(cfg, seed) == nil {
		t.Fatal("mismatched metadata")
	}
	for _, id := range []string{"", "contains space", "account\r\nheader", strings.Repeat("a", 129), "ü"} {
		if ValidAccountID(id) {
			t.Fatal("unsafe account id")
		}
	}
}

func TestChatGPTPublishedRotationSurvivesProcessCrash(t *testing.T) {
	if dir := os.Getenv("HUSH_TEST_CHATGPT_CRASH_DIR"); dir != "" {
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil {
			os.Exit(3)
		}
		key, err := age.ParseX25519Identity(strings.TrimSpace(line))
		if err != nil {
			os.Exit(4)
		}
		manager := NewManager(dir, []age.Identity{key}, key.Recipient(), log.New(io.Discard, "", 0))
		if manager.Adopt("chatgpt-main") != nil {
			os.Exit(5)
		}
		raw, _ := json.Marshal(map[string]any{"access_token": chatGPTJWT("account_1"), "refresh_token": "persisted-successor", "expires_in": 3600})
		manager.httpClient = fakeDoer{status: 200, body: string(raw)}.client()
		if _, err := manager.Refresh("chatgpt-main"); err != nil {
			os.Exit(6)
		}
		fmt.Fprintln(os.Stdout, "published")
		io.Copy(io.Discard, reader)
		os.Exit(0)
	}
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	cfg := chatGPTConfig()
	if err := m.Register(cfg, chatGPTSeed()); err != nil {
		t.Fatal(err)
	}
	m.Stop()
	cmd := exec.Command(os.Args[0], "-test.run=^TestChatGPTPublishedRotationSurvivesProcessCrash$")
	cmd.Env = append(os.Environ(), "HUSH_TEST_CHATGPT_CRASH_DIR="+dir)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	fmt.Fprintln(input, key.String())
	if line, err := bufio.NewReader(output).ReadString('\n'); err != nil || line != "published\n" {
		t.Fatal("child did not publish rotation")
	}
	cmd.Process.Kill()
	cmd.Wait()
	next := newTestManager(t, dir, key)
	if err := next.Adopt(cfg.Name); err != nil {
		t.Fatal(err)
	}
	state := next.lookup(cfg.Name).tokens.Load()
	if state.refresh != "persisted-successor" || state.metadata["account_id"] != "account_1" || state.access == "" {
		t.Fatal("published rotated tuple lost after process crash")
	}
}

type testTokenTransport func(*http.Request) (*http.Response, error)

func (f testTokenTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestChatGPTTokenRedirectDoesNotSpendRefreshAgain(t *testing.T) {
	var redirected atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1); w.WriteHeader(200) }))
	defer foreign.Close()
	first := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", foreign.URL+"/TOKEN_CANARY")
		w.WriteHeader(307)
	}))
	defer first.Close()
	target, _ := url.Parse(first.URL)
	client := first.Client()
	transport := client.Transport
	client.Transport = testTokenTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != ChatGPTTokenURL {
			return http.DefaultTransport.RoundTrip(req)
		}
		clone := req.Clone(req.Context())
		u := *req.URL
		u.Scheme = target.Scheme
		u.Host = target.Host
		clone.URL = &u
		return transport.RoundTrip(clone)
	})
	_, err := grants[GrantChatGPT].Mint(context.Background(), client, chatGPTConfig(), "REFRESH_CANARY")
	if err == nil || redirected.Load() != 0 || strings.Contains(err.Error(), "TOKEN_CANARY") || strings.Contains(err.Error(), "REFRESH_CANARY") {
		t.Fatalf("redirect not contained: count%d err%v", redirected.Load(), err)
	}
}
