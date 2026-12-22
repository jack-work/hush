package device

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type answer struct {
	Status     int             `json:"status"`
	Body       json.RawMessage `json:"body"`
	RetryAfter string          `json:"retry_after"`
	Drop       bool            `json:"drop"`
	Stays      bool            `json:"stays"`
}

type loginRow struct {
	Name    string          `json:"name"`
	Code    json.RawMessage `json:"code"`
	Status  int             `json:"code_status"`
	Moved   string          `json:"code_location"`
	HostOf  string          `json:"on_host_of"`
	Refuse  string          `json:"refuse"`
	Config  string          `json:"hush_toml"`
	Answers []answer        `json:"answers"`
	Cancel  int             `json:"cancel"`
	Runs    int             `json:"runs"`
	Want    struct {
		Prompt    *Prompt  `json:"prompt"`
		Codes     int      `json:"codes"`
		Polls     []int    `json:"polls"`
		Error     string   `json:"error"`
		ErrorCode string   `json:"error_code"`
		Trouble   string   `json:"trouble"`
		Is        string   `json:"is"`
		Printed   []string `json:"printed"`
		Silent    bool     `json:"silent"`
	} `json:"want"`
}

type server struct {
	row   loginRow
	start time.Time
	codes int
	polls []int

	elsewhere bool
}

func (s *server) RoundTrip(r *http.Request) (*http.Response, error) {
	reply := func(a answer) *http.Response {
		h := http.Header{}
		if a.RetryAfter != "" {
			h.Set("Retry-After", a.RetryAfter)
		}
		return &http.Response{StatusCode: a.Status, Header: h, Body: io.NopCloser(bytes.NewReader(a.Body)), Request: r}
	}
	if r.URL.Host != "auth.example" {
		s.elsewhere = true
	}
	if r.URL.Path == "/device" {
		s.codes++
		resp := reply(answer{Status: max(s.row.Status, http.StatusOK), Body: s.row.Code})
		if s.row.Moved != "" {
			resp.Header.Set("Location", s.row.Moved)
		}
		return resp, nil
	}
	s.polls = append(s.polls, int(time.Since(s.start)/time.Second))
	if len(s.row.Answers) == 0 {
		return reply(answer{Status: http.StatusBadRequest, Body: []byte(`{"error":"authorization_pending"}`)}), nil
	}
	a := s.row.Answers[0]
	if !a.Stays {
		s.row.Answers = s.row.Answers[1:]
	}
	if a.Drop {
		return nil, errors.New("connection refused")
	}
	return reply(a), nil
}

func TestLogin(t *testing.T) {
	raw, err := os.ReadFile("testdata/login.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []loginRow
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rows); err != nil {
		t.Fatal(err)
	}
	ends := map[string]error{"denied": ErrDenied, "expired": ErrExpired, "stopped": ErrStopped, "cancelled": context.Canceled}
	for _, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			dir := t.TempDir()
			if row.Config != "" {
				t.Setenv("HUSH_CONFIG_DIR", dir)
				t.Setenv("HUSH_STATE_DIR", dir)
				if err := os.WriteFile(filepath.Join(dir, "hush.toml"), []byte(row.Config), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if row.Cancel != 0 {
					defer time.AfterFunc(time.Duration(row.Cancel)*time.Second, cancel).Stop()
				}
				srv := &server{row: row, start: time.Now()}
				var printed bytes.Buffer
				var prompt *Prompt
				opened := ""
				login := Login{
					DeviceURL: "https://auth.example/device", TokenURL: "https://auth.example/token", ClientID: "client", Scopes: "openid",
					StateDir: dir, Client: &http.Client{Transport: srv, Timeout: 30 * time.Second}, Out: &printed,
					Check: func(p Prompt) error {
						prompt = &p
						if row.Refuse != "" {
							return errors.New(row.Refuse)
						}
						if row.HostOf != "" {
							return OnHostOf(row.HostOf)(p)
						}
						return nil
					},
					Open: func(page string) { opened = page },
				}
				if row.Config != "" {
					login.StateDir = ""
				}
				var tok Tokens
				var err error
				for range max(row.Runs, 1) {
					tok, err = login.Run(ctx)
				}
				want := row.Want
				if !reflect.DeepEqual(prompt, want.Prompt) {
					t.Fatalf("asked the caller about %+v, want %+v", prompt, want.Prompt)
				}
				if srv.codes != want.Codes || !slices.Equal(srv.polls, want.Polls) {
					t.Fatalf("%d codes, asked at %v; want %d and %v", srv.codes, srv.polls, want.Codes, want.Polls)
				}
				if want.Error == "" && (err != nil || tok.AccessToken != "at") {
					t.Fatalf("not signed in: %v", err)
				}
				if want.Error != "" && (err == nil || !strings.Contains(err.Error(), want.Error)) {
					t.Fatalf("err = %v, want %q", err, want.Error)
				}
				if want.Is != "" && !errors.Is(err, ends[want.Is]) {
					t.Fatalf("err = %v is not %q", err, want.Is)
				}
				if got := Code(err); got != want.ErrorCode {
					t.Fatalf("code %q, want %q", got, want.ErrorCode)
				}
				if got := Trouble(err); got != want.Trouble {
					t.Fatalf("trouble %q, want %q", got, want.Trouble)
				}
				if want.Silent && (printed.Len() != 0 || opened != "") {
					t.Fatalf("printed %q and opened %q, want nothing", printed.String(), opened)
				}
				if !want.Silent && opened != want.Prompt.URIComplete {
					t.Fatalf("opened %q, want the page with the code in it", opened)
				}
				if err != nil && strings.ContainsFunc(err.Error(), func(r rune) bool { return r < ' ' || r > '~' }) {
					t.Fatalf("the error is not plain text: %q", err)
				}
				if srv.elsewhere {
					t.Fatal("a redirect was followed")
				}
				for _, line := range want.Printed {
					if !strings.Contains(printed.String(), line) {
						t.Fatalf("printed %q, want %q in it", printed.String(), line)
					}
				}
				if err != nil && strings.Contains(err.Error(), "DEVICE-CODE") || strings.Contains(printed.String(), "DEVICE-CODE") {
					t.Fatal("the device code left the package")
				}
			})
		})
	}
}

func TestClockIsNeverEarly(t *testing.T) {
	day := time.Date(2026, 12, 22, 0, 0, 0, 0, time.Local)
	for _, row := range []struct {
		name string
		at   time.Duration
		want string
	}{
		{"on the minute", 19*time.Hour + 4*time.Minute, "19:04 on Tue 22 Dec"},
		{"a second after", 19*time.Hour + 4*time.Minute + time.Second, "19:05 on Tue 22 Dec"},
		{"into the next day", 24*time.Hour - time.Second, "00:00 on Wed 23 Dec"},
	} {
		if got := Clock(day.Add(row.at)); got != row.want {
			t.Errorf("%s: %q, want %q", row.name, got, row.want)
		}
	}
}
