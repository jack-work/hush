package oskeyring

import (
	"errors"

	ss "github.com/zalando/go-keyring/secret_service"
)

type Presence int

const (
	Present Presence = iota
	Missing
	Locked
	Unavailable
)

func (p Presence) String() string {
	switch p {
	case Present:
		return "present"
	case Missing:
		return "missing"
	case Locked:
		return "locked"
	default:
		return "unavailable"
	}
}

type Prober interface {
	Probe(service, account string) (Presence, error)
}

var errNoProbe = errors.New("this keyring backend cannot answer without reading the secret")

func Probe(service, account string) (Presence, error) {
	p, err := boundedCall(func(b Backend) (Presence, error) {
		p, ok := b.(Prober)
		if !ok {
			return Unavailable, errNoProbe
		}
		return p.Probe(service, account)
	})
	if err != nil {
		return Unavailable, err
	}
	return p, nil
}

func (secretService) Probe(service, account string) (Presence, error) {
	svc, err := ss.NewSecretService()
	if err != nil {
		return Unavailable, err
	}
	collection := svc.GetLoginCollection()
	locked, err := collection.GetProperty("org.freedesktop.Secret.Collection.Locked")
	if err != nil {
		return Unavailable, err
	}
	if isLocked, _ := locked.Value().(bool); isLocked {
		return Locked, nil
	}
	items, err := svc.SearchItems(collection, map[string]string{"username": account, "service": service})
	if err != nil {
		return Unavailable, err
	}
	if len(items) == 0 {
		return Missing, nil
	}
	return Present, nil
}
