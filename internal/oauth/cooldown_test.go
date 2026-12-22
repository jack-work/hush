//go:build !windows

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
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	HoldWrite  string `json:"hold_write"`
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
	Files       []string         `json:"files"`
	Logged      int              `json:"logged"`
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
	writing string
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
	w.writing = a.HoldWrite
	if a.Hold != "" {
		hold := w.holds[a.Hold]
		w.held++
		w.mu.Unlock()
		select {
		case <-hold:
		case <-time.After(3 * time.Second):
			a = coolAnswer{Drop: true}
		}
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
	m.cooldowns.store.owner = w.owner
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

func (w *coolWorld) owner() int {
	w.mu.Lock()
	hold := w.writing
	w.writing = ""
	if hold != "" {
		w.held++
	}
	w.mu.Unlock()
	if hold != "" {
		select {
		case <-w.holds[hold]:
		case <-time.After(3 * time.Second):
		}
	}
	return os.Geteuid()
}

func (w *coolWorld) writeHeld(done <-chan struct{}) {
	w.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		w.mu.Lock()
		waiting := w.writing != ""
		w.mu.Unlock()
		if !waiting {
			return
		}
		select {
		case <-done:
			w.t.Fatal("the request ended without writing its wait")
		default:
		}
		if time.Now().After(deadline) {
			w.t.Fatal("the wait was never written")
		}
	}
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
			w.writeHeld(done)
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
	case "boot":
		for _, proc := range args {
			if err := w.boot(proc).Start(); err != nil {
				w.t.Fatal(err)
			}
		}
	case "put":
		w.put(w.fileName(args[0]), args[1])
	case "touch":
		at := w.start.Add(w.offset(args[1]))
		if err := os.Chtimes(filepath.Join(w.cooldownDir(), w.fileName(args[0])), at, at); err != nil {
			w.t.Fatal(err)
		}
	case "dir":
		w.spoilDir(args[0])
	case "clear":
		if n, err := w.procs["agent"].cooldowns.Clear(coolEndpoint); n != 1 || err != nil {
			w.t.Fatalf("cleared %d: %v", n, err)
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

func (w *coolWorld) cooldownDir() string { return filepath.Join(w.dir, cooldownDirName) }

func (w *coolWorld) offset(s string) time.Duration {
	w.t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		w.t.Fatal(err)
	}
	return time.Duration(n) * time.Second
}

func (w *coolWorld) fileName(s string) string {
	w.t.Helper()
	hash, rest, ok := strings.Cut(s, ".")
	if !ok || hash != "H" {
		return s
	}
	at, claim, _ := strings.Cut(rest, ".")
	if raw, ok := strings.CutPrefix(at, "raw:"); ok {
		at = raw
	} else {
		at = strconv.FormatInt(w.start.Add(w.offset(at)).Unix(), 10)
	}
	if claim != "" {
		claim = "." + claim
	}
	return endpointHash(endpointKey(coolEndpoint)) + "." + at + claim
}

func (w *coolWorld) put(name, kind string) {
	w.t.Helper()
	if err := os.MkdirAll(w.cooldownDir(), 0o700); err != nil {
		w.t.Fatal(err)
	}
	path := filepath.Join(w.cooldownDir(), name)
	var err error
	switch kind {
	case "empty":
		err = os.WriteFile(path, nil, 0o600)
	case "garbage":
		err = os.WriteFile(path, []byte{0, 0xff, '\n', '{'}, 0o600)
	case "dir":
		err = os.Mkdir(path, 0o700)
	case "symlink":
		target := filepath.Join(w.dir, "target")
		if err = os.WriteFile(target, nil, 0o600); err == nil {
			err = os.Symlink(target, path)
		}
	case "fifo":
		err = syscall.Mkfifo(path, 0o600)
	default:
		w.t.Fatalf("unknown kind %q", kind)
	}
	if err != nil {
		w.t.Fatal(err)
	}
	if kind == "empty" || kind == "garbage" {
		now := w.clock()
		if err := os.Chtimes(path, now, now); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *coolWorld) spoilDir(how string) {
	w.t.Helper()
	dir := w.cooldownDir()
	var err error
	switch how {
	case "read-only":
		if err = os.MkdirAll(dir, 0o700); err == nil {
			err = os.Chmod(dir, 0o500)
		}
		w.t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	case "open":
		if err = os.MkdirAll(dir, 0o700); err == nil {
			err = os.Chmod(dir, 0o755)
		}
	case "symlink":
		if err = os.Mkdir(filepath.Join(w.dir, "elsewhere"), 0o700); err == nil {
			err = os.Symlink(filepath.Join(w.dir, "elsewhere"), dir)
		}
	case "root's":
		if err = os.MkdirAll(dir, 0o700); err == nil {
			for _, m := range w.procs {
				m.cooldowns.store.owner = func() int { return os.Geteuid() + 1 }
			}
		}
	default:
		w.t.Fatalf("unknown dir %q", how)
	}
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *coolWorld) files() []string {
	entries, err := os.ReadDir(w.cooldownDir())
	if err != nil {
		return nil
	}
	var out []string
	hash := endpointHash(endpointKey(coolEndpoint)) + "."
	for _, e := range entries {
		name := e.Name()
		if rest, ok := strings.CutPrefix(name, hash); ok {
			at, claim, _ := strings.Cut(rest, ".")
			if secs, err := strconv.ParseInt(at, 10, 64); err == nil && at[0] != '+' && at[0] != '0' {
				at = strconv.FormatInt(secs-w.start.Unix(), 10)
			} else {
				at = "raw:" + at
			}
			name = strings.TrimSuffix("H."+at+"."+claim, ".")
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return out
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
				for _, hold := range []string{a.Hold, a.HoldWrite} {
					if hold != "" {
						w.holds[hold] = make(chan struct{})
					}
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
			if got := w.files(); row.Files != nil && !slices.Equal(got, row.Files) {
				t.Fatalf("files %q, want %q", got, row.Files)
			}
			w.mu.Lock()
			logs := w.logs.String()
			w.mu.Unlock()
			if got := strings.Count(logs, "oauth: token-cooldown:"); got != row.Logged {
				t.Fatalf("%d lines about the directory, want %d:\n%s", got, row.Logged, logs)
			}
		})
	}
}

func TestAClosureOnDiskIsPrivateAndNamesOnlyTheEndpoint(t *testing.T) {
	dir := t.TempDir()
	var logs bytes.Buffer
	c := OpenCooldowns(dir, log.New(&logs, "", 0))
	secret := "https://user:SECRET@auth.example:443/api/oidc/token?key=SECRET#SECRET"
	_, err := c.Ask(secret, clientOver(fakeDoer{status: http.StatusTooManyRequests}), func(client *http.Client) (Tokens, error) {
		_, err := client.Get("https://auth.example/")
		return Tokens{}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	refused := c.Check(secret)
	if refused == nil || !strings.Contains(refused.Error(), coolEndpoint) {
		t.Fatalf("the refusal does not name the endpoint: %v", refused)
	}
	files, err := filepath.Glob(filepath.Join(dir, cooldownDirName, "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("files %q: %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil || string(raw) != coolEndpoint+"\n" {
		t.Fatalf("content %q: %v", raw, err)
	}
	for path, want := range map[string]os.FileMode{files[0]: 0o600, filepath.Dir(files[0]): 0o700} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: mode %v, want %v: %v", path, fi.Mode().Perm(), want, err)
		}
	}
	if all := refused.Error() + files[0] + logs.String(); strings.Contains(all, "SECRET") {
		t.Fatalf("a secret part of the URL got out: %s", all)
	}
}

func TestCooldownListNamesConfiguredEndpointsAndOpensNothing(t *testing.T) {
	w := &coolWorld{t: t, dir: t.TempDir(), start: time.Now().Truncate(time.Second)}
	w.now = w.start
	c := OpenCooldowns(w.dir, log.New(io.Discard, "", 0))
	other := "00000000000000aa." + strconv.FormatInt(w.start.Unix()+200, 10)
	w.put(w.fileName("H.100"), "garbage")
	w.put(w.fileName("H.50"), "empty")
	w.put(other, "empty")
	w.put(w.fileName("H.300"), "fifo")
	w.put(w.fileName("H.100.claim.1"), "fifo")
	got, err := c.List([]string{"https://AUTH.example/api/oidc/token?key=x", "::"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Closure{{coolEndpoint, w.start.Add(100 * time.Second)}, {"00000000000000aa", w.start.Add(200 * time.Second)}}
	if !slices.EqualFunc(got, want, func(a, b Closure) bool { return a.Endpoint == b.Endpoint && a.Until.Equal(b.Until) }) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if n, err := c.Clear(""); n != 2 || err != nil {
		t.Fatalf("cleared %d: %v", n, err)
	}
	if left := w.files(); !slices.Equal(left, []string{"H.300"}) {
		t.Fatalf("left %q; an entry hush did not write is not removed", left)
	}
}

func TestACooldownIsHeldInWallTime(t *testing.T) {
	c := OpenCooldowns(t.TempDir(), log.New(io.Discard, "", 0))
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
