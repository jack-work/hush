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
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const coolEndpoint = "https://auth.example/api/oidc/token"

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

type pollAnswer struct {
	Status     int    `json:"status"`
	Body       string `json:"body"`
	RetryAfter string `json:"retry_after"`
	Drop       bool   `json:"drop"`
}

type pollJump struct {
	At int `json:"at"`
	By int `json:"by"`
}

type pollRow struct {
	Name     string       `json:"name"`
	Life     int          `json:"life"`
	Interval int          `json:"interval"`
	Approved int          `json:"approved"`
	Closed   int          `json:"closed"`
	Cancel   int          `json:"cancel"`
	Once     int          `json:"once"`
	Jump     pollJump     `json:"wall_clock_jumps"`
	Terminal bool         `json:"terminal"`
	Answers  []pollAnswer `json:"answers"`
	Want     []int        `json:"want"`
	Error    string       `json:"error"`
	Printed  []string     `json:"printed"`
	NoCode   bool         `json:"no_code"`
}

type pollWorld struct {
	row        pollRow
	start, now time.Time
	polls      []int
	codes      int
	cancel     context.CancelFunc
}

func (w *pollWorld) second() int { return int(w.now.Sub(w.start) / time.Second) }

func (w *pollWorld) sleep(ctx context.Context, d time.Duration) error {
	w.now = w.now.Add(d)
	if w.row.Cancel != 0 && w.second() >= w.row.Cancel {
		w.cancel()
	}
	return ctx.Err()
}

func (w *pollWorld) RoundTrip(r *http.Request) (*http.Response, error) {
	answer := func(status int, body string) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
	}
	if strings.HasSuffix(r.URL.Path, "/device") {
		w.codes++
		return answer(http.StatusOK, fmt.Sprintf(`{"device_code":"dc","user_code":"ABCD","verification_uri":"https://auth.example/d","expires_in":%d,"interval":%d}`, w.row.Life, w.row.Interval)), nil
	}
	w.polls = append(w.polls, w.second())
	if len(w.row.Answers) > 0 {
		a := w.row.Answers[0]
		w.row.Answers = w.row.Answers[1:]
		if a.Drop {
			return nil, errors.New("connection reset")
		}
		resp := answer(a.Status, a.Body)
		if a.RetryAfter != "" {
			resp.Header.Set("Retry-After", a.RetryAfter)
		}
		return resp, nil
	}
	if w.row.Approved != 0 && w.second() >= w.row.Approved {
		return answer(http.StatusOK, `{"access_token":"at","refresh_token":"rt","expires_in":600}`), nil
	}
	return answer(http.StatusBadRequest, `{"error":"authorization_pending"}`), nil
}

func (w *pollWorld) signIn(ctx context.Context, p *DevicePoller) error {
	da, err := p.Start(ctx, "https://auth.example/device", "openid")
	if err != nil {
		return err
	}
	if w.row.Once == 0 {
		_, err := p.Wait(ctx, da)
		return err
	}
	for range w.row.Once + 1 {
		if _, err = p.Once(ctx, da); !errors.Is(err, ErrDevicePending) {
			return err
		}
		w.now = w.now.Add(time.Second)
	}
	return err
}

func TestDevicePolling(t *testing.T) {
	for _, row := range loadRows[pollRow](t, "testdata/device_poll.json") {
		t.Run(row.Name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			start := time.Unix(2_000_000_000, 0)
			w := &pollWorld{row: row, start: start, now: start, cancel: cancel}
			c := OpenCooldowns(t.TempDir(), log.New(io.Discard, "", 0))
			c.now, c.slack = func() time.Time { return w.now }, func() time.Duration { return 0 }
			if row.Closed != 0 {
				tk, err := c.admit(coolEndpoint)
				if err != nil {
					t.Fatal(err)
				}
				c.settle(tk, endpointAnswer{sent: true, status: http.StatusTooManyRequests, wait: time.Duration(row.Closed) * time.Second})
			}
			var printed bytes.Buffer
			p := NewDevicePoller(c, &http.Client{Transport: w}, coolEndpoint, "client")
			p.Now, p.Sleep = c.now, w.sleep
			p.wall = func() time.Time {
				if w.second() >= row.Jump.At {
					return w.now.Add(time.Duration(row.Jump.By) * time.Second)
				}
				return w.now
			}
			p.Waiting = waitingLine(&printed, row.Terminal, c.now, func(time.Time) time.Time { return p.wall() })
			err := w.signIn(ctx, p)
			if !slices.Equal(w.polls, row.Want) {
				t.Fatalf("asked at %v, want %v", w.polls, row.Want)
			}
			if row.Error == "" && err != nil || row.Error != "" && (err == nil || !strings.Contains(err.Error(), row.Error)) {
				t.Fatalf("err = %v, want %q", err, row.Error)
			}
			if want := map[bool]int{false: 1, true: 0}[row.NoCode]; w.codes != want {
				t.Fatalf("asked for %d codes, want %d", w.codes, want)
			}
			for _, line := range row.Printed {
				if !strings.Contains(printed.String(), line) {
					t.Fatalf("printed %q, want %q in it", printed.String(), line)
				}
			}
			if lines := strings.Count(printed.String(), "\n"); row.Terminal && lines != 0 || !row.Terminal && lines > 10 {
				t.Fatalf("%d lines printed, terminal %v", lines, row.Terminal)
			}
		})
	}
}
