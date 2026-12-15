package oauth

import (
	"strings"
	"testing"
)

func TestEveryRefusalLogsTheStatusAndCodeButNeverTheBody(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"invalid_grant", 400, `{"error":"invalid_grant","error_description":"BODY_CANARY"}`, "(HTTP 400, invalid_grant): permanent"},
		{"rate limit", 429, `{"error":{"type":"rate_limit_error","message":"BODY_CANARY"}}`, "(HTTP 429, rate_limit_error): transient"},
		{"gateway page", 403, `<html>BODY_CANARY</html>`, "(HTTP 403): transient"},
		{"server error", 502, `BODY_CANARY`, "(HTTP 502): transient"},
		{"endpoint-chosen code", 400, `{"error":"BODY_CANARY"}`, "(HTTP 400, unlisted error code): permanent"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, logs := loggedManager(t, t.TempDir(), newTestKey(t))
			registerLeaky(t, m)
			m.httpClient = clientOver(echoDoer{status: c.status, body: c.body})
			_, _, _ = m.RefreshFull(testCfg.Name)
			line := "oauth: " + testCfg.Name + " token endpoint refused the refresh " + c.want
			if !strings.Contains(logs.String(), line) {
				t.Fatalf("log lacks %q:\n%s", line, logs.String())
			}
			if strings.Contains(logs.String(), "BODY_CANARY") {
				t.Fatal("log carries the body")
			}
			assertNoToken(t, "log", logs.String())
		})
	}
}
