package oauth

import (
	"errors"
	"sync"
	"testing"
)

// Finding M2, from the FuzzRefreshMachine seeds "70187020" and "+B1870X000":
// another agent refreshes, the endpoint revokes the grant, the other agent
// refreshes again and latches, then ours is refused. The newer tokens on
// disk are latched, so ours must latch too, not answer ok once with them.
func latchedByAnotherAgent(t *testing.T) (*Manager, *tokenAwareDoer) {
	t.Helper()
	dir, key := t.TempDir(), newTestKey(t)
	ours := newTestManager(t, dir, key)
	if err := ours.Register(testCfg, Tokens{AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 3600}); err != nil {
		t.Fatalf("register: %v", err)
	}
	other := newTestManager(t, dir, key)
	if err := other.Start(); err != nil {
		t.Fatalf("start other: %v", err)
	}
	endpoint := &tokenAwareDoer{accept: map[string]string{
		"R1": `{"access_token":"A2","refresh_token":"R2","expires_in":3600}`,
	}}
	other.httpClient = clientOver(endpoint)
	ours.httpClient = clientOver(endpoint)
	if tok, err := other.Refresh(testCfg.Name); err != nil || tok != "A2" {
		t.Fatalf("other refresh = %q, %v; want A2", tok, err)
	}
	endpoint.accept = map[string]string{}
	if _, err := other.Refresh(testCfg.Name); !errors.Is(err, ErrRefreshPermanent) {
		t.Fatalf("other refresh after revocation = %v, want ErrRefreshPermanent", err)
	}
	return ours, endpoint
}

func TestRefusedRefreshDoesNotAdoptALatchedDisk(t *testing.T) {
	ours, endpoint := latchedByAnotherAgent(t)
	tok, err := ours.Refresh(testCfg.Name)
	if !errors.Is(err, ErrRefreshPermanent) || tok != "" {
		t.Fatalf("refresh over a latched disk = %q, %v; want ErrRefreshPermanent and no token", tok, err)
	}
	lease, err := ours.Lease(testCfg.Name)
	if err != nil || !lease.SignInNeeded {
		t.Fatalf("lease after the refusal = %+v, %v; want sign-in needed", lease, err)
	}
	posts := len(endpoint.seen)
	if _, err := ours.Refresh(testCfg.Name); !errors.Is(err, ErrRefreshPermanent) {
		t.Fatalf("second refresh = %v, want ErrRefreshPermanent", err)
	}
	if len(endpoint.seen) != posts {
		t.Fatalf("a latched grant POSTed again: %v", endpoint.seen[posts:])
	}
}

func TestConcurrentRefusedRefreshesDoNotAdoptALatchedDisk(t *testing.T) {
	ours, _ := latchedByAnotherAgent(t)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	toks := make([]string, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			toks[i], errs[i] = ours.Refresh(testCfg.Name)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if !errors.Is(err, ErrRefreshPermanent) || toks[i] != "" {
			t.Fatalf("caller %d = %q, %v; want ErrRefreshPermanent and no token", i, toks[i], err)
		}
	}
}
