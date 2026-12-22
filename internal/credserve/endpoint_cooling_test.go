//go:build linux

package credserve

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestARefreshThatMeetsA429SaysWhenToTryAgain(t *testing.T) {
	r := newRig(t, seedTokens(3600))
	r.ep.setAnswer(func(int64, *http.Request) (int, string) { return 429, `{}` })
	req, _ := http.NewRequest("POST", "http://minter/refresh/"+instName, nil)
	resp, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&doc)
	if resp.StatusCode != http.StatusServiceUnavailable || doc["error"] != "endpoint_cooling" || !strings.Contains(doc["reason"], "next try at") {
		t.Fatalf("the refresh that met the 429 answered %d %v, want endpoint_cooling with the next try", resp.StatusCode, doc)
	}
	if n := r.ep.posts.Load(); n != 1 {
		t.Fatalf("%d requests went out, want 1", n)
	}
}
