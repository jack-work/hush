//go:build unix

package oauth

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const maxClientSecret = 1024

func ReadClientSecret(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("client secret file: the path is not absolute")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", errors.New("client secret file: cannot open " + path)
	}
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "", errors.New("client secret file: " + path + " is not a regular file")
	}
	if st.Uid != uint32(os.Geteuid()) && st.Uid != 0 {
		return "", errors.New("client secret file: " + path + " belongs to another user")
	}
	if st.Mode&0o027 != 0 {
		return "", errors.New("client secret file: " + path + " is writable by its group or open to others (want 0400, 0440 or 0600)")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxClientSecret+3))
	if err != nil {
		return "", errors.New("client secret file: cannot read " + path)
	}
	defer clear(raw)
	body := raw
	if n := len(body); n > 0 && body[n-1] == '\n' {
		body = body[:n-1]
		if n := len(body); n > 0 && body[n-1] == '\r' {
			body = body[:n-1]
		}
	}
	if len(body) == 0 || len(body) > maxClientSecret {
		return "", errors.New("client secret file: " + path + " must hold one value of 1 to 1024 bytes")
	}
	for _, c := range body {
		if c < 0x21 || c > 0x7e {
			return "", errors.New("client secret file: " + path + " must hold one line of printable ASCII")
		}
	}
	return string(body), nil
}
