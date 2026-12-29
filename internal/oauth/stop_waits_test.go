package oauth

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type slowRotation struct {
	takes   time.Duration
	entered chan struct{}
	posts   int
}

func (s *slowRotation) RoundTrip(r *http.Request) (*http.Response, error) {
	s.posts++
	close(s.entered)
	select {
	case <-r.Context().Done():
		return nil, r.Context().Err()
	case <-time.After(s.takes):
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"access_token":"A2","refresh_token":"R2","expires_in":3600}`)), Request: r}, nil
	}
}

// On 2026-12-28 a stop cancelled a refresh the provider had already answered
// for, and the sign-in was gone: R1 was replaced and R2 never arrived.
func TestStopWaitsForTheAnswerToARefreshThatWasSent(t *testing.T) {
	for _, row := range []struct {
		name    string
		takes   time.Duration
		stopped time.Duration
		stop    error
		file    string
	}{
		{"answered at once", 0, 0, nil, "R2"},
		{"answered after 10 s", 10 * time.Second, 10 * time.Second, nil, "R2"},
		{"answered after 29 s", 29 * time.Second, 29 * time.Second, nil, "R2"},
		{"never answered", time.Hour, 30 * time.Second, ErrDrainUncertain, "R1"},
	} {
		t.Run(row.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := newTestManager(t, t.TempDir(), newTestKey(t))
				if err := m.Register(testCfg, pairOf("1")); err != nil {
					t.Fatal(err)
				}
				server := &slowRotation{takes: row.takes, entered: make(chan struct{})}
				m.httpClient = &http.Client{Transport: server}
				refreshed := make(chan error, 1)
				go func() { _, err := m.Refresh(testCfg.Name); refreshed <- err }()
				<-server.entered
				start := time.Now()
				if err := m.Stop(); !errors.Is(err, row.stop) || row.stop == nil && err != nil {
					t.Fatalf("Stop = %v, want %v", err, row.stop)
				}
				if took := time.Since(start); took != row.stopped {
					t.Fatalf("Stop took %s, want %s", took, row.stopped)
				}
				if err := <-refreshed; (err == nil) != (row.file == "R2") {
					t.Fatalf("refresh: %v", err)
				}
				_, disk, _, err := m.loadFile(m.filePath(testCfg.Name))
				if err != nil || disk.refresh != row.file {
					t.Fatalf("the file holds %q, want %q (%v)", disk.refresh, row.file, err)
				}
				if server.posts != 1 {
					t.Fatalf("%d requests, want 1", server.posts)
				}
			})
		})
	}
}
