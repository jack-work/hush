package oauth

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type reply struct {
	status int
	header map[string]string
	body   string
}

type scriptedEndpoint struct {
	mu    sync.Mutex
	reply reply
	posts int
}

func (e *scriptedEndpoint) answer(r reply) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reply = r
}

func (e *scriptedEndpoint) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.posts
}

func (e *scriptedEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
	e.mu.Lock()
	e.posts++
	rep := e.reply
	e.mu.Unlock()
	for k, v := range rep.header {
		w.Header().Set(k, v)
	}
	w.WriteHeader(rep.status)
	io.WriteString(w, rep.body)
}

func minted(access, refresh string) reply {
	return reply{status: 200, body: fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"expires_in":600}`, access, refresh)}
}

type transientFixture struct {
	m     *Manager
	end   *scriptedEndpoint
	clock *time.Time
	cfg   Config
}

func newTransientFixture(t *testing.T, grant string) *transientFixture {
	t.Helper()
	end := &scriptedEndpoint{}
	srv := httptest.NewServer(end)
	t.Cleanup(srv.Close)

	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	clock := time.Unix(1_000_000, 0)
	m.now = func() time.Time { return clock }
	m.jitter = func(d time.Duration) time.Duration { return d }
	m.httpClient = srv.Client()

	cfg := Config{Name: "prov", TokenURL: srv.URL, ClientID: "client-1", Grant: grant}
	if err := m.Register(cfg, Tokens{AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 600}); err != nil {
		t.Fatalf("register: %v", err)
	}
	return &transientFixture{m: m, end: end, clock: &clock, cfg: cfg}
}

func (f *transientFixture) advance(d time.Duration) { *f.clock = f.clock.Add(d) }

func (f *transientFixture) stored(t *testing.T) plaintextTokens {
	t.Helper()
	_, tok, _, err := f.m.loadFile(f.m.filePath(f.cfg.Name))
	if err != nil {
		t.Fatalf("load stored credential: %v", err)
	}
	return tok
}

func (f *transientFixture) wantPairKept(t *testing.T) {
	t.Helper()
	for where, tok := range map[string]plaintextTokens{"memory": *f.m.lookup(f.cfg.Name).tokens.Load(), "disk": f.stored(t)} {
		if tok.refresh != "R1" || tok.access != "A1" || tok.relogin != "" {
			t.Fatalf("%s: pair = %q/%q relogin %q, want A1/R1 untouched", where, tok.access, tok.refresh, tok.relogin)
		}
	}
}

var grantKinds = map[string]string{"refresh_token": "", "client_credentials": GrantClientCredentials}

type overHandler struct{ http.Handler }

func (h overHandler) RoundTrip(r *http.Request) (*http.Response, error) {
	served := r.Clone(r.Context())
	if served.Body == nil {
		served.Body = http.NoBody
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, served)
	return rec.Result(), nil
}

type grantCase struct {
	cfg    Config
	seed   Tokens
	minted string
}

func everyGrant() map[string]grantCase {
	pair := Tokens{AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 600}
	const next = `{"access_token":"A2","refresh_token":"R2","expires_in":600}`
	plain := Config{Name: "prov", TokenURL: "https://token.invalid/oauth/token", ClientID: "client-1"}
	secret := plain
	secret.Grant = GrantClientCredentials
	return map[string]grantCase{
		GrantRefreshToken:      {plain, pair, next},
		GrantClientCredentials: {secret, pair, next},
		GrantEntra:             {entraConfig(), pair, next},
		GrantAnthropic:         {anthropicConfig(), anthropicSeed(), next},
		GrantAntigravity:       {antigravityConfig(), antigravitySeed(), next},
		GrantChatGPT:           {chatGPTConfig(), chatGPTSeed(), fmt.Sprintf(`{"access_token":%q,"refresh_token":"R2","expires_in":600}`, chatGPTJWT("account_1"))},
		GrantCopilot:           {copilotConfig("https://token.invalid/copilot"), pair, fmt.Sprintf(`{"token":"A2","expires_at":%d}`, time.Now().Add(time.Hour).Unix())},
	}
}

func newGrantFixture(t *testing.T, g grantCase) *transientFixture {
	t.Helper()
	end := &scriptedEndpoint{}
	m := newTestManager(t, t.TempDir(), newTestKey(t))
	clock := time.Unix(1_000_000, 0)
	m.now = func() time.Time { return clock }
	m.jitter = func(d time.Duration) time.Duration { return d }
	m.httpClient = &http.Client{Transport: overHandler{end}}
	if err := m.Register(g.cfg, g.seed); err != nil {
		t.Fatalf("register: %v", err)
	}
	return &transientFixture{m: m, end: end, clock: &clock, cfg: g.cfg}
}

type verdict struct {
	class   error
	posts   int
	wait    time.Duration
	latched bool
}

func TestEveryGrantReadsARefusalTheSameWay(t *testing.T) {
	retry := func(v string) map[string]string { return map[string]string{"Retry-After": v} }
	waits := func(d time.Duration) verdict { return verdict{class: ErrRefreshTransient, posts: 1, wait: d} }
	dead := verdict{class: ErrRefreshPermanent, posts: 1, latched: true}
	throttled := `{"error":"temporarily_unavailable","error_description":"Too many requests. Try again later."}`
	github := func(v verdict) *verdict { return &v }
	refused := func(code string) string { return `{"error":"` + code + `"}` }

	rows := []struct {
		name    string
		rep     reply
		want    verdict
		copilot *verdict // where GitHub's rule differs: only a 401 is the credential's own
	}{
		{name: "429 asking for 1933 s", rep: reply{429, retry("1933"), throttled}, want: waits(1933 * time.Second)},
		{name: "429 asking for a day", rep: reply{429, retry("86400"), throttled}, want: waits(24 * time.Hour)},
		{name: "429 asking for more than a day", rep: reply{429, retry("86401"), throttled}, want: waits(24 * time.Hour)},
		{name: "429 asking for more than fits", rep: reply{429, retry("99999999999999999999"), throttled}, want: waits(24 * time.Hour)},
		{name: "429 naming a date", rep: reply{429, retry("in 1933 s"), throttled}, want: waits(1933 * time.Second)},
		{name: "429 naming a past date", rep: reply{429, retry("in -3600 s"), throttled}, want: waits(time.Second)},
		{name: "429 naming no wait", rep: reply{429, nil, throttled}, want: waits(time.Second)},
		{name: "429 naming a negative wait", rep: reply{429, retry("-5"), throttled}, want: waits(time.Second)},
		{name: "429 naming junk", rep: reply{429, retry("soon"), throttled}, want: waits(time.Second)},
		{name: "429 with an HTML body", rep: reply{429, retry("60"), "<html>"}, want: waits(time.Minute)},
		{name: "503 asking for 30 s", rep: reply{503, retry("30"), ""}, want: waits(30 * time.Second)},
		{name: "503", rep: reply{503, nil, "upstream down"}, want: waits(time.Second)},
		{name: "500", rep: reply{500, nil, refused("server_error")}, want: waits(time.Second)},
		{name: "400 temporarily_unavailable", rep: reply{400, nil, throttled}, want: waits(time.Second)},
		{name: "400 slow_down", rep: reply{400, nil, refused("slow_down")}, want: waits(time.Second)},
		{name: "401 invalid_client", rep: reply{401, nil, refused("invalid_client")}, want: dead},
		{name: "401 with an HTML body", rep: reply{401, nil, "<html>"}, want: waits(time.Second), copilot: github(dead)},
		{name: "400 invalid_grant", rep: reply{400, nil, refused("invalid_grant")}, want: dead, copilot: github(waits(time.Second))},
		{name: "400 invalid_grant asking for 60 s", rep: reply{400, retry("60"), refused("invalid_grant")}, want: dead, copilot: github(waits(time.Minute))},
		{name: "400 invalid_request", rep: reply{400, nil, refused("invalid_request")}, want: dead, copilot: github(waits(time.Second))},
		{name: "400 invalid_scope", rep: reply{400, nil, refused("invalid_scope")}, want: dead, copilot: github(waits(time.Second))},
		{name: "400 unauthorized_client", rep: reply{400, nil, refused("unauthorized_client")}, want: dead, copilot: github(waits(time.Second))},
		{name: "400 unsupported_grant_type", rep: reply{400, nil, refused("unsupported_grant_type")}, want: dead, copilot: github(waits(time.Second))},
		{name: "403 with an HTML body", rep: reply{403, nil, "<html>"}, want: waits(time.Second)},
		{name: "408", rep: reply{408, nil, ""}, want: waits(time.Second)},
		{name: "425", rep: reply{425, nil, ""}, want: waits(time.Second)},
	}

	grants := everyGrant()
	for _, name := range GrantNames() {
		if _, ok := grants[name]; !ok {
			t.Errorf("grant %s has no row in everyGrant", name)
		}
	}
	for kind, g := range grants {
		for _, row := range rows {
			t.Run(kind+"/"+row.name, func(t *testing.T) {
				want, rep, slack := row.want, row.rep, time.Duration(0)
				if kind == GrantCopilot && row.copilot != nil {
					want = *row.copilot
				}
				var secs int
				if n, _ := fmt.Sscanf(rep.header["Retry-After"], "in %d s", &secs); n == 1 {
					rep.header = retry(time.Now().Add(time.Duration(secs) * time.Second).UTC().Format(http.TimeFormat))
					slack = min(5*time.Second, want.wait/2)
				}
				f := newGrantFixture(t, g)
				f.end.answer(rep)

				_, err := f.m.Refresh(f.cfg.Name)
				if !errors.Is(err, want.class) || errors.Is(err, ErrRefreshTransient) == errors.Is(err, ErrRefreshPermanent) {
					t.Fatalf("err = %v, want only %v", err, want.class)
				}
				if got := f.end.count(); got != want.posts {
					t.Fatalf("%d requests for one refusal, want %d", got, want.posts)
				}
				if stored := f.stored(t); (stored.relogin != "") != want.latched || stored.refresh != g.seed.RefreshToken || stored.access != g.seed.AccessToken {
					t.Fatalf("disk: latch %q, pair kept %v; want latched %v and the pair kept", stored.relogin, stored.refresh == g.seed.RefreshToken && stored.access == g.seed.AccessToken, want.latched)
				}

				f.end.answer(reply{status: 200, body: g.minted})
				if want.latched {
					f.advance(48 * time.Hour)
					if _, err := f.m.Refresh(f.cfg.Name); !errors.Is(err, ErrRefreshPermanent) || f.end.count() != want.posts {
						t.Fatalf("a dead credential asked again: %v, %d requests", err, f.end.count())
					}
					return
				}
				f.advance(want.wait - slack - time.Millisecond)
				if _, err := f.m.Refresh(f.cfg.Name); !errors.Is(err, ErrRefreshTransient) || f.end.count() != want.posts {
					t.Fatalf("asked again before %s: %v, %d requests", want.wait, err, f.end.count())
				}
				f.advance(slack + time.Millisecond)
				if _, err := f.m.Refresh(f.cfg.Name); err != nil || f.end.count() != want.posts+1 {
					t.Fatalf("not asked again after %s: %v, %d requests", want.wait, err, f.end.count())
				}
				if stored := f.stored(t); stored.access == g.seed.AccessToken && kind != GrantChatGPT || stored.relogin != "" {
					t.Fatalf("disk after recovery: latch %q, access unchanged", stored.relogin)
				}
			})
		}
	}
}

func TestTransportFailureKeepsThePairAndALaterRefreshSucceeds(t *testing.T) {
	for kind, grant := range grantKinds {
		t.Run(kind, func(t *testing.T) {
			f := newTransientFixture(t, grant)
			reachable := f.m.httpClient
			f.m.httpClient = clientOver(refusingDoer{})
			if _, err := f.m.Refresh(f.cfg.Name); !errors.Is(err, ErrRefreshTransient) || errors.Is(err, ErrRefreshPermanent) {
				t.Fatalf("err = %v, want transient only", err)
			}
			f.wantPairKept(t)

			f.end.answer(minted("A2", "R2"))
			f.m.httpClient = clientOver(reachable)
			f.advance(time.Minute)
			if got, err := f.m.Refresh(f.cfg.Name); err != nil || got != "A2" {
				t.Fatalf("after the network came back: %q, %v", got, err)
			}
		})
	}
}

type refusingDoer struct{}

func (refusingDoer) Do(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial tcp: connection refused")
}

func TestASignInEndsARunningRetryAfter(t *testing.T) {
	f := newTransientFixture(t, "")
	f.end.answer(reply{429, map[string]string{"Retry-After": "1933"}, ""})
	if _, err := f.m.Refresh(f.cfg.Name); !errors.Is(err, ErrRefreshTransient) {
		t.Fatalf("err = %v", err)
	}
	if err := f.m.Register(f.cfg, Tokens{AccessToken: "A5", RefreshToken: "R5", ExpiresIn: 600}); err != nil {
		t.Fatalf("register: %v", err)
	}
	f.end.answer(minted("A6", "R6"))
	if got, err := f.m.Refresh(f.cfg.Name); err != nil || got != "A6" {
		t.Fatalf("a refresh right after a sign-in = %q, %v; want A6", got, err)
	}
}

func TestClassifyRefusal(t *testing.T) {
	retry := func(v string) http.Header { return http.Header{"Retry-After": {v}} }
	cases := []struct {
		name   string
		status int
		header http.Header
		body   string
		class  error
		wait   time.Duration
	}{
		{"ok", 200, nil, "", nil, 0},
		{"429", 429, retry("7"), "", ErrRefreshTransient, 7 * time.Second},
		{"500", 500, nil, "", ErrRefreshTransient, 0},
		{"599", 599, nil, "", ErrRefreshTransient, 0},
		{"temporarily_unavailable on 400", 400, nil, `{"error":"temporarily_unavailable"}`, ErrRefreshTransient, 0},
		{"slow_down on 400", 400, nil, `{"error":"slow_down"}`, ErrRefreshTransient, 0},
		{"invalid_grant", 400, retry("7"), `{"error":"invalid_grant"}`, ErrRefreshPermanent, 0},
		{"invalid_client", 401, nil, `{"error":"invalid_client"}`, ErrRefreshPermanent, 0},
		{"403 page from a gateway", 403, nil, "<html>", ErrRefreshTransient, 0},
		{"400 without an oauth error", 400, nil, "<html>", ErrRefreshTransient, 0},
		{"401 without an oauth error", 401, nil, "", ErrRefreshTransient, 0},
		{"anthropic nested 400", 400, nil, `{"error":{"type":"invalid_request_error","message":"x"}}`, ErrRefreshPermanent, 0},
		{"anthropic nested 401", 401, nil, `{"error":{"type":"authentication_error","message":"x"}}`, ErrRefreshPermanent, 0},
		{"anthropic nested 529", 529, nil, `{"error":{"type":"overloaded_error","message":"x"}}`, ErrRefreshTransient, 0},
		{"openai nested expired 401", 401, nil, `{"error":{"message":"x","type":"invalid_request_error","code":"refresh_token_expired"}}`, ErrRefreshPermanent, 0},
		{"openai nested reused 401", 401, nil, `{"error":{"code":"refresh_token_reused"}}`, ErrRefreshPermanent, 0},
		{"openai nested invalidated 401", 401, nil, `{"error":{"code":"refresh_token_invalidated"}}`, ErrRefreshPermanent, 0},
		{"openai nested expired 400", 400, nil, `{"error":{"code":"refresh_token_expired"}}`, ErrRefreshPermanent, 0},
		{"nested object without a code", 403, nil, `{"error":{"message":"Forbidden"}}`, ErrRefreshTransient, 0},
		{"anthropic moved route", 404, nil, `{"error":{"type":"not_found_error","message":"x"}}`, ErrRefreshTransient, 0},
		{"anthropic rate limit on a 400", 400, nil, `{"error":{"type":"rate_limit_error","message":"x"}}`, ErrRefreshTransient, 0},
		{"anthropic overloaded on a 400", 400, nil, `{"error":{"type":"overloaded_error","message":"x"}}`, ErrRefreshTransient, 0},
		{"anthropic api_error on a 403", 403, nil, `{"error":{"type":"api_error","message":"x"}}`, ErrRefreshTransient, 0},
		{"anthropic too large", 413, nil, `{"error":{"type":"request_too_large","message":"x"}}`, ErrRefreshTransient, 0},
		{"anthropic permission", 403, nil, `{"error":{"type":"permission_error","message":"x"}}`, ErrRefreshPermanent, 0},
		{"408", 408, nil, "", ErrRefreshTransient, 0},
		{"425", 425, nil, "", ErrRefreshTransient, 0},
		{"404 endpoint gone", 404, nil, "<html>", ErrRefreshTransient, 0},
		{"403 with an oauth error", 403, nil, `{"error":"insufficient_scope"}`, ErrRefreshPermanent, 0},
		{"307 refused redirect", 307, nil, "", ErrRefreshTransient, 0},
		{"anthropic 429 nested", 429, nil, `{"error":{"type":"rate_limit_error","message":"Rate limited. Please try again later."}}`, ErrRefreshTransient, 0},
		{"invalid_grant on 401", 401, nil, `{"error":"invalid_grant"}`, ErrRefreshPermanent, 0},
		{"unauthorized_client", 400, nil, `{"error":"unauthorized_client"}`, ErrRefreshPermanent, 0},
		{"negative Retry-After", 429, retry("-5"), "", ErrRefreshTransient, 0},
		{"junk Retry-After", 429, retry("soon"), "", ErrRefreshTransient, 0},
		{"huge Retry-After", 429, retry("99999999999999999999"), "", ErrRefreshTransient, 0},
		{"past date Retry-After", 503, retry(time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)), "", ErrRefreshTransient, 0},
	}
	for _, c := range cases {
		got := classifyRefusal(c.status, c.header, []byte(c.body))
		if c.class == nil {
			if got != nil {
				t.Errorf("%s: got %v, want nil", c.name, got)
			}
			continue
		}
		if !errors.Is(got, c.class) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.class)
		}
		if c.class == ErrRefreshTransient && errors.Is(got, ErrRefreshPermanent) {
			t.Errorf("%s: both classes", c.name)
		}
		wait := retryAfterOf(fmt.Errorf("wrapped: %w", got))
		want := c.wait
		if c.name == "huge Retry-After" {
			want = retryAfterCeiling
		}
		if wait != want {
			t.Errorf("%s: wait = %s, want %s", c.name, wait, want)
		}
	}
	if strings.Contains(classifyRefusal(429, nil, nil).Error(), "TOKEN") {
		t.Error("classifier text carries body")
	}
}
