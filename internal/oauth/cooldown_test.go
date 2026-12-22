package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
)

const coolEndpoint = "https://auth.example/api/oidc/token"

type coolCredential struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Grant  string `json:"grant"`
	Left   int    `json:"left"`
	Secret string `json:"secret"`
}

type coolAnswer struct {
	Status     int    `json:"status"`
	RetryAfter string `json:"retry_after"`
	Date       int    `json:"date"`
	Body       string `json:"body"`
	Location   string `json:"location"`
	Hold       string `json:"hold"`
	Drop       bool   `json:"drop"`
}

type coolRow struct {
	Name        string           `json:"name"`
	Credentials []coolCredential `json:"credentials"`
	Background  bool             `json:"background"`
	Anyone      bool             `json:"anyone"`
	Slack       int              `json:"slack"`
	Answers     []coolAnswer     `json:"answers"`
	Steps       []string         `json:"steps"`
	Want        []string         `json:"want"`
	Refused     []string         `json:"refused"`
	Latched     []string         `json:"latched"`
}

func loadRows[T any](t *testing.T, path string) []T {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rows []T
	if err := dec.Decode(&rows); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return rows
}

type coolTimer struct {
	at   time.Time
	proc string
	ch   chan time.Time
}

type coolWorld struct {
	t   *testing.T
	row coolRow
	dir string
	key *age.X25519Identity

	mu      sync.Mutex
	start   time.Time
	now     time.Time
	timers  []coolTimer
	answers []coolAnswer
	holds   map[string]chan struct{}
	held    int
	sent    []string
	refused []string
	procs   map[string]*Manager
	logs    bytes.Buffer
	calls   sync.WaitGroup
}

func (w *coolWorld) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func (w *coolWorld) second() int { return int(w.now.Sub(w.start) / time.Second) }

func (w *coolWorld) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.logs.Write(p)
}

func (w *coolWorld) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	form, _ := url.ParseQuery(string(body))
	name := form.Get("refresh_token") + form.Get("client_secret") + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	w.mu.Lock()
	w.sent = append(w.sent, fmt.Sprintf("%d %s", w.second(), strings.TrimPrefix(name, "R-")))
	a := coolAnswer{Status: http.StatusOK}
	if len(w.answers) > 0 {
		a, w.answers = w.answers[0], w.answers[1:]
	}
	if a.Hold != "" {
		hold := w.holds[a.Hold]
		w.held++
		w.mu.Unlock()
		<-hold
		w.mu.Lock()
	}
	now := w.now
	w.mu.Unlock()
	if a.Drop {
		return nil, errors.New("connection reset")
	}
	if a.Status == http.StatusOK && a.Body == "" {
		a.Body = `{"access_token":"A2","expires_in":600}`
	}
	resp := &http.Response{StatusCode: a.Status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(a.Body)), Request: r}
	if a.RetryAfter != "" {
		resp.Header.Set("Retry-After", a.RetryAfter)
	}
	if a.Date != 0 {
		resp.Header.Set("Retry-After", now.Add(time.Duration(a.Date)*time.Second).UTC().Format(http.TimeFormat))
	}
	if a.Location != "" {
		resp.Header.Set("Location", a.Location)
	}
	return resp, nil
}

func (w *coolWorld) boot(proc string) *Manager {
	w.t.Helper()
	m := NewManager(w.dir, []age.Identity{w.key}, w.key.Recipient(), log.New(w, "", 0))
	m.now = w.clock
	m.jitter = func(d time.Duration) time.Duration { return d }
	m.cooldowns.slack = func() time.Duration { return time.Duration(w.row.Slack) * time.Second }
	m.httpClient = &http.Client{Transport: w}
	m.after = func(d time.Duration) <-chan time.Time {
		w.mu.Lock()
		defer w.mu.Unlock()
		ch := make(chan time.Time, 1)
		if w.row.Background {
			w.timers = append(w.timers, coolTimer{at: w.now.Add(d), proc: proc, ch: ch})
		}
		return ch
	}
	w.procs[proc] = m
	return m
}

func (w *coolWorld) stop(proc string) {
	m := w.procs[proc]
	if m == nil {
		return
	}
	_ = m.Stop()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.timers = slices.DeleteFunc(w.timers, func(c coolTimer) bool { return c.proc == proc })
}

func (w *coolWorld) idle() {
	w.t.Helper()
	if !w.row.Background {
		return
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		w.mu.Lock()
		quiet := len(w.timers)+w.held == len(w.row.Credentials)
		w.mu.Unlock()
		if quiet {
			return
		}
	}
	w.t.Fatal("the background loops did not come to rest")
}

func (w *coolWorld) advance(second int) {
	w.t.Helper()
	to := w.start.Add(time.Duration(second) * time.Second)
	for {
		w.idle()
		w.mu.Lock()
		first := -1
		for i, c := range w.timers {
			if !c.at.After(to) && (first < 0 || c.at.Before(w.timers[first].at)) {
				first = i
			}
		}
		if first < 0 {
			w.now = to
			w.mu.Unlock()
			return
		}
		due := w.timers[first]
		w.timers = slices.Delete(w.timers, first, first+1)
		if due.at.After(w.now) {
			w.now = due.at
		}
		w.mu.Unlock()
		due.ch <- due.at
	}
}

func (w *coolWorld) refresh(who string) {
	proc, name := "agent", who
	if p, n, ok := strings.Cut(who, "/"); ok {
		proc, name = p, n
	}
	_, err := w.procs[proc].Refresh(name)
	w.note(who, err)
}

func (w *coolWorld) note(who string, err error) {
	var cooling *CoolingError
	if errors.As(err, &cooling) {
		w.mu.Lock()
		w.refused = append(w.refused, fmt.Sprintf("%d %s %d", w.second(), who, int(cooling.Next.Sub(w.start)/time.Second)))
		w.mu.Unlock()
	}
}

func (w *coolWorld) requests() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.sent)
}

func (w *coolWorld) do(verb string, args []string) {
	w.t.Helper()
	switch verb {
	case "run":
	case "refresh":
		for _, who := range args {
			w.refresh(who)
		}
	case "start":
		for _, who := range args {
			before := w.requests()
			done := make(chan struct{})
			w.calls.Add(1)
			go func() { defer w.calls.Done(); defer close(done); w.refresh(who) }()
			for w.requests() == before {
				select {
				case <-done:
					before = -1
				case <-time.After(time.Millisecond):
				}
			}
		}
	case "together":
		var back sync.WaitGroup
		var mu sync.Mutex
		returned := 0
		for _, who := range args {
			back.Add(1)
			w.calls.Add(1)
			go func() {
				defer w.calls.Done()
				back.Done()
				back.Wait()
				w.refresh(who)
				mu.Lock()
				returned++
				mu.Unlock()
			}()
		}
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			mu.Lock()
			w.mu.Lock()
			quiet := returned+w.held == len(args)
			w.mu.Unlock()
			mu.Unlock()
			if quiet {
				return
			}
			if time.Now().After(deadline) {
				w.t.Fatalf("%v did not all return or wait for an answer", args)
			}
		}
	case "mint":
		for _, name := range args {
			cfg := Config{Name: name, TokenURL: coolEndpoint, ClientID: "client", Grant: GrantClientCredentials}
			w.note(name, w.procs["agent"].Register(cfg, Tokens{RefreshToken: "R-" + name}))
		}
	case "exchange":
		m, cfg := w.procs["agent"], anthropicConfig()
		if err := m.BeginLogin(cfg.Name); err != nil {
			w.t.Fatal(err)
		}
		w.note("exchange", m.CompleteLogin(context.Background(), cfg, "code", "state", "verifier", 0))
	case "release":
		for _, name := range args {
			w.mu.Lock()
			w.held--
			w.mu.Unlock()
			close(w.holds[name])
		}
		if w.row.Background {
			w.idle()
			return
		}
		w.settled(args)
	case "restart":
		w.stop("agent")
		if err := w.boot("agent").Start(); err != nil {
			w.t.Fatal(err)
		}
	case "sign-in":
		for _, name := range args {
			for _, c := range w.row.Credentials {
				if c.Name == name {
					w.register(c, "A9")
				}
			}
		}
	default:
		w.t.Fatalf("unknown step %q", verb)
	}
}

func (w *coolWorld) settled(names []string) {
	w.t.Helper()
	want := 0
	for _, h := range w.holds {
		select {
		case <-h:
		default:
			want++
		}
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		busy := 0
		for _, m := range w.procs {
			m.mu.RLock()
			for _, st := range m.configs {
				st.mu.Lock()
				if st.flight != nil {
					busy++
				}
				st.mu.Unlock()
			}
			m.mu.RUnlock()
		}
		w.mu.Lock()
		held := w.held
		w.mu.Unlock()
		if busy <= held {
			return
		}
	}
	w.t.Fatalf("the requests released by %v did not finish (%d still held)", names, want)
}

func (w *coolWorld) register(c coolCredential, access string) {
	w.t.Helper()
	if c.URL == "" {
		c.URL = coolEndpoint
	}
	left := c.Left
	if left == 0 {
		left = 600
	}
	cfg := Config{Name: c.Name, TokenURL: c.URL, ClientID: "client", Grant: c.Grant}
	switch c.Grant {
	case GrantAnthropic:
		cfg = anthropicConfig()
		cfg.Name = c.Name
	case GrantAntigravity:
		cfg = antigravityConfig()
		cfg.Name = c.Name
	}
	if err := w.procs["agent"].Register(cfg, Tokens{AccessToken: access, RefreshToken: "R-" + c.Name, ExpiresIn: left}); err != nil {
		w.t.Fatalf("register %s: %v", c.Name, err)
	}
	if c.Secret != "" {
		w.procs["agent"].SetClientSecretFile(c.Name, w.dir+"/"+c.Secret)
	}
}

func (w *coolWorld) latched() []string {
	var out []string
	for _, c := range w.row.Credentials {
		if st := w.procs["agent"].lookup(c.Name); st != nil && st.tokens.Load().relogin != "" {
			out = append(out, c.Name)
		}
	}
	return out
}

func TestEndpointCooldown(t *testing.T) {
	for _, row := range loadRows[coolRow](t, "testdata/endpoint_cooldown.json") {
		t.Run(row.Name, func(t *testing.T) {
			start := time.Unix(2_000_000_000, 0)
			w := &coolWorld{t: t, row: row, dir: t.TempDir(), key: newTestKey(t), start: start, now: start, answers: row.Answers, holds: map[string]chan struct{}{}, procs: map[string]*Manager{}}
			for _, a := range row.Answers {
				if a.Hold != "" {
					w.holds[a.Hold] = make(chan struct{})
				}
			}
			t.Cleanup(func() {
				for _, h := range w.holds {
					select {
					case <-h:
					default:
						close(h)
					}
				}
				w.calls.Wait()
				for proc := range w.procs {
					w.stop(proc)
				}
			})
			w.boot("agent")
			for _, c := range row.Credentials {
				w.register(c, "A1")
			}
			for _, step := range row.Steps {
				var second int
				var verb string
				if n, err := fmt.Sscanf(step, "%d %s", &second, &verb); n != 2 || err != nil {
					t.Fatalf("step %q: %v", step, err)
				}
				w.advance(second)
				w.do(verb, strings.Fields(step)[2:])
			}
			w.mu.Lock()
			sent, refused := slices.Clone(w.sent), slices.Clone(w.refused)
			w.mu.Unlock()
			if row.Anyone {
				for i, s := range sent {
					sent[i], _, _ = strings.Cut(s, " ")
				}
			}
			if !slices.Equal(sent, row.Want) {
				t.Fatalf("sent %q, want %q", sent, row.Want)
			}
			if row.Refused != nil && !slices.Equal(refused, row.Refused) {
				t.Fatalf("refused %q, want %q", refused, row.Refused)
			}
			if got := w.latched(); !slices.Equal(got, row.Latched) {
				t.Fatalf("latched %q, want %q", got, row.Latched)
			}
		})
	}
}

func TestACooldownIsHeldInWallTime(t *testing.T) {
	c := NewCooldowns()
	tk, err := c.admit(coolEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	c.settle(tk, endpointAnswer{sent: true, status: http.StatusTooManyRequests})
	s := c.state(endpointKey(coolEndpoint)).Load()
	if s.until != s.until.Round(0) {
		t.Fatalf("the deadline %v carries a monotonic reading, which stops while the machine sleeps", s.until)
	}
}
