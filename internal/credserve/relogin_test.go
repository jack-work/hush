//go:build linux

package credserve

import "testing"

func TestReloginAdviceNamesTheRouteThatWorksUnderTheMinter(t *testing.T) {
	spain := &Config{
		Instances: map[string]Instance{"anthropic-max": {Kind: "anthropic"}},
		Principals: map[string]Principal{
			"cred": {Users: []string{"rou2"}, Socket: "/run/hush/cred.sock", Credentials: []string{"anthropic-max"}},
			"drop": {Users: []string{"rou2"}, Socket: "/run/hush/drop.sock", Login: true, Refresh: true},
		},
	}
	noLogin := &Config{Instances: map[string]Instance{"anthropic-max": {Kind: "anthropic"}}}
	cases := []struct {
		name string
		conf *Config
		cred string
		want string
	}{
		{"login principal", spain, "anthropic-max", "POST /login-start/anthropic-max then /login-complete/anthropic-max on /run/hush/drop.sock (users rou2); `hush cred login` is refused while the minter holds the state lock"},
		{"no login principal", noLogin, "anthropic-max", "stop the minter, then run `hush cred login anthropic-max` as its user; while it runs the state lock refuses that command"},
		{"unknown credential", spain, "other", ""},
	}
	for _, c := range cases {
		if got := ReloginAdvice(c.conf)(c.cred); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
