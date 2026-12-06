package agent

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

func askOp(sockPath, op string) (Response, error) {
	conn, err := net.DialTimeout("unix", sockPath, 200*time.Millisecond)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := json.NewEncoder(conn).Encode(Request{Op: op, Values: map[string]string{"plain": "not sealed"}}); err != nil {
		return Response{}, err
	}
	var resp Response
	err = json.NewDecoder(conn).Decode(&resp)
	return resp, err
}

func runLifetimeAgent(t *testing.T, ttl, max time.Duration) (*Agent, <-chan time.Time) {
	t.Helper()
	a := newTestAgent(t, tempRuntimeDir(t), t.TempDir())
	a.ttl = ttl
	a.SetMaxLifetime(max)
	exited := make(chan time.Time, 1)
	go func() {
		a.Run()
		exited <- time.Now()
	}()
	waitForSocket(t, a.sockPath())
	t.Cleanup(func() { a.closeListener() })
	return a, exited
}

func lifeUnder(t *testing.T, a *Agent, exited <-chan time.Time, op string, every, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case at := <-exited:
			return at.Sub(start)
		case <-tick.C:
			if time.Since(start) > limit {
				t.Fatalf("agent still alive after %s", limit)
			}
			askOp(a.sockPath(), op)
		}
	}
}

func TestWorkRenewsTheTTLUpToTheCap(t *testing.T) {
	a, exited := runLifetimeAgent(t, 400*time.Millisecond, 1500*time.Millisecond)
	lived := lifeUnder(t, a, exited, "decrypt", 100*time.Millisecond, 5*time.Second)
	if lived < 1200*time.Millisecond || lived > 2500*time.Millisecond {
		t.Fatalf("a busy agent lived %s; want about its 1.5s cap, well past its 400ms ttl", lived)
	}
}

func TestStatusPollingDoesNotRenewTheTTL(t *testing.T) {
	a, exited := runLifetimeAgent(t, 400*time.Millisecond, 10*time.Second)
	lived := lifeUnder(t, a, exited, "status", 50*time.Millisecond, 5*time.Second)
	if lived > 1200*time.Millisecond {
		t.Fatalf("an agent asked only for status lived %s; want about its 400ms ttl", lived)
	}
}

func TestWithoutACapTheTTLIsAHardLifetime(t *testing.T) {
	a, exited := runLifetimeAgent(t, 400*time.Millisecond, 0)
	lived := lifeUnder(t, a, exited, "decrypt", 50*time.Millisecond, 5*time.Second)
	if lived > 1200*time.Millisecond {
		t.Fatalf("with no max_ttl a busy agent lived %s; want its 400ms ttl, as before", lived)
	}
}

func TestIdleAgentExitsAtItsTTLDespiteALongCap(t *testing.T) {
	a, exited := runLifetimeAgent(t, 300*time.Millisecond, 10*time.Second)
	if _, err := askOp(a.sockPath(), "decrypt"); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Fatal("an idle agent outlived its ttl by seconds")
	}
}

func TestStatusReportsTheIdleTTLAndTheCap(t *testing.T) {
	a, _ := runLifetimeAgent(t, time.Minute, time.Hour)
	resp, err := askOp(a.sockPath(), "status")
	if err != nil {
		t.Fatal(err)
	}
	idle, err1 := time.ParseDuration(resp.TTLRemaining)
	max, err2 := time.ParseDuration(resp.MaxRemaining)
	if err1 != nil || err2 != nil {
		t.Fatalf("status = %+v", resp)
	}
	if idle > time.Minute || idle < 50*time.Second || max > time.Hour || max < 59*time.Minute {
		t.Fatalf("status idle %s cap %s; want about 1m and 1h", idle, max)
	}
}
