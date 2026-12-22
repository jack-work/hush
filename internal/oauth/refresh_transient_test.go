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
	st := m.lookup(cfg.Name)
	withPrev := *st.tokens.Load()
	withPrev.prevRefresh = "R0"
	st.tokens.Store(&withPrev)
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

func TestTransientRefusalKeepsThePairAndALaterRefreshSucceeds(t *testing.T) {
	throttled := `{"error":"temporarily_unavailable","error_description":"Too many requests. The endpoint is temporarily unavailable. Try again later."}`
	cases := []struct {
		name string
		rep  reply
		wait time.Duration
	}{
		{"429 with Retry-After", reply{429, map[string]string{"Retry-After": "120"}, throttled}, 120 * time.Second},
		{"429 asking for 1933 s", reply{429, map[string]string{"Retry-After": "1933"}, throttled}, 1933 * time.Second},
		{"429 asking for more than a day", reply{429, map[string]string{"Retry-After": "86401"}, throttled}, 24 * time.Hour},
		{"429 without Retry-After", reply{429, nil, throttled}, time.Second},
		{"503", reply{503, nil, "upstream down"}, time.Second},
		{"503 with Retry-After", reply{503, map[string]string{"Retry-After": "30"}, ""}, 30 * time.Second},
		{"temporarily_unavailable on 400", reply{400, nil, throttled}, time.Second},
		{"slow_down on 400", reply{400, nil, `{"error":"slow_down"}`}, time.Second},
	}
	for kind, grant := range grantKinds {
		for _, c := range cases {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				f := newTransientFixture(t, grant)
				f.end.answer(c.rep)

				_, err := f.m.Refresh(f.cfg.Name)
				if !errors.Is(err, ErrRefreshTransient) || errors.Is(err, ErrRefreshPermanent) {
					t.Fatalf("err = %v, want transient only", err)
				}
				if got := f.end.count(); got != 1 {
					t.Fatalf("%d POSTs for one transient refusal, want 1: the previous token must not be tried", got)
				}
				f.wantPairKept(t)

				f.advance(c.wait - time.Millisecond)
				if _, err := f.m.Refresh(f.cfg.Name); !errors.Is(err, ErrRefreshTransient) {
					t.Fatalf("inside the wait: err = %v", err)
				}
				if got := f.end.count(); got != 1 {
					t.Fatalf("POSTed again %s early", time.Millisecond)
				}

				f.end.answer(minted("A2", "R2"))
				f.advance(time.Millisecond)
				got, err := f.m.Refresh(f.cfg.Name)
				if err != nil || got != "A2" {
					t.Fatalf("after the wait: %q, %v; want A2", got, err)
				}
				if tok := f.stored(t); tok.access != "A2" || tok.relogin != "" {
					t.Fatalf("disk after recovery = %q relogin %q", tok.access, tok.relogin)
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
			f.m.httpClient = refusingDoer{}
			if _, err := f.m.Refresh(f.cfg.Name); !errors.Is(err, ErrRefreshTransient) || errors.Is(err, ErrRefreshPermanent) {
				t.Fatalf("err = %v, want transient only", err)
			}
			f.wantPairKept(t)

			f.end.answer(minted("A2", "R2"))
			f.m.httpClient = reachable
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

func TestRetryAfterHTTPDate(t *testing.T) {
	f := newTransientFixture(t, "")
	at := time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)
	f.end.answer(reply{503, map[string]string{"Retry-After": at}, ""})
	if _, err := f.m.Refresh(f.cfg.Name); !errors.Is(err, ErrRefreshTransient) {
		t.Fatalf("err = %v", err)
	}
	f.advance(60 * time.Second)
	f.m.Refresh(f.cfg.Name)
	if got := f.end.count(); got != 1 {
		t.Fatalf("POSTed before the date: %d", got)
	}
	f.end.answer(minted("A2", "R2"))
	f.advance(31 * time.Second)
	if got, err := f.m.Refresh(f.cfg.Name); err != nil || got != "A2" {
		t.Fatalf("after the date: %q, %v", got, err)
	}
}

func TestTerminalRefusalClearsThePairAndStaysCleared(t *testing.T) {
	cases := []struct {
		name string
		rep  reply
	}{
		{"invalid_grant", reply{400, nil, `{"error":"invalid_grant","error_description":"The refresh token has not been found"}`}},
		{"invalid_client", reply{401, nil, `{"error":"invalid_client"}`}},
		{"unauthorized_client", reply{400, nil, `{"error":"unauthorized_client"}`}},
		{"invalid_request", reply{400, nil, `{"error":"invalid_request"}`}},
		{"unsupported_grant_type", reply{400, nil, `{"error":"unsupported_grant_type"}`}},
		{"invalid_scope", reply{400, nil, `{"error":"invalid_scope"}`}},
	}
	for kind, grant := range grantKinds {
		for _, c := range cases {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				f := newTransientFixture(t, grant)
				f.end.answer(c.rep)
				if _, err := f.m.Refresh(f.cfg.Name); !errors.Is(err, ErrRefreshPermanent) {
					t.Fatalf("err = %v, want permanent", err)
				}
				if tok := f.stored(t); tok.relogin == "" {
					t.Fatal("a terminal refusal left the credential usable on disk")
				}
				posts := f.end.count()
				f.end.answer(minted("A2", "R2"))
				f.advance(time.Hour)
				if _, err := f.m.Refresh(f.cfg.Name); !errors.Is(err, ErrRefreshPermanent) {
					t.Fatalf("a dead credential refreshed again: %v", err)
				}
				if got := f.end.count(); got != posts {
					t.Fatalf("POSTed %d more times for a credential known dead", got-posts)
				}
			})
		}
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
		{"unparseable 4xx", 403, nil, "<html>", ErrRefreshPermanent, 0},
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
