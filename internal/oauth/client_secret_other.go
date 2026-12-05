//go:build !unix

package oauth

import "errors"

func ReadClientSecret(string) (string, error) {
	return "", errors.New("client secret file: not supported on this platform")
}
