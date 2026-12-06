package oskeyring

import (
	"errors"
	"testing"
	"time"
)

type probed struct {
	reads    int
	presence Presence
}

func (p *probed) Get(string, string) (string, error) { p.reads++; return "not-a-real-passphrase", nil }
func (p *probed) Set(string, string, string) error   { return nil }
func (p *probed) Delete(string, string) error        { return nil }
func (p *probed) Probe(string, string) (Presence, error) {
	return p.presence, nil
}

type blind struct{}

func (blind) Get(string, string) (string, error) { return "", nil }
func (blind) Set(string, string, string) error   { return nil }
func (blind) Delete(string, string) error        { return nil }

func TestProbeAnswersWithoutReadingTheSecret(t *testing.T) {
	for _, want := range []Presence{Present, Missing, Locked} {
		b := &probed{presence: want}
		restore := Use(b, time.Second)
		got, err := Probe("svc-probe-test", "acct")
		restore()
		if err != nil || got != want {
			t.Fatalf("Probe = %s, %v; want %s", got, err, want)
		}
		if b.reads != 0 {
			t.Fatalf("Probe read the secret %d times", b.reads)
		}
	}
}

func TestProbeOnABackendThatCannotProbeIsUnavailable(t *testing.T) {
	defer Use(blind{}, time.Second)()
	got, err := Probe("svc-probe-test", "acct")
	if got != Unavailable || !errors.Is(err, errNoProbe) {
		t.Fatalf("Probe = %s, %v; want unavailable, errNoProbe", got, err)
	}
}

type stuckProber struct{ silent }

func (s stuckProber) Probe(string, string) (Presence, error) { <-s.release; return Present, nil }

func TestProbeGivesUpOnAKeyringThatNeverAnswers(t *testing.T) {
	s := stuckProber{silent{release: make(chan struct{})}}
	restore := Use(s, 50*time.Millisecond)
	defer func() { close(s.release); restore() }()
	got, err := Probe("svc-probe-test", "acct")
	if got != Unavailable || !errors.Is(err, ErrUnresponsive) {
		t.Fatalf("Probe = %s, %v; want unavailable, unresponsive", got, err)
	}
}
