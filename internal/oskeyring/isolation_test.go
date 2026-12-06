package oskeyring

import (
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 12-06: a test run on a real session bus deleted the owner's live entry.
// A test process must never hold the Secret Service as its keyring.
func TestATestProcessNeverGetsTheSecretService(t *testing.T) {
	if osKeyringReachable() {
		t.Fatal("osKeyringReachable() is true inside go test")
	}
	b, _, _ := current()
	if _, ok := b.(secretService); ok {
		t.Fatal("the default backend under go test is the Secret Service")
	}
	if _, ok := b.(*Memory); !ok {
		t.Fatalf("the default backend under go test is %T, want *Memory", b)
	}
}

// The guard above only holds if every keyring call goes through this
// package. A direct call to go-keyring from any other file bypasses it.
func TestNothingButOskeyringImportsGoKeyring(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not at %s: %v", root, err)
	}
	self, _ := filepath.Abs(".")
	fset := token.NewFileSet()
	var offenders []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || filepath.Dir(path) == self {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasPrefix(p, "github.com/zalando/go-keyring") {
				rel, _ := filepath.Rel(root, path)
				offenders = append(offenders, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(offenders) > 0 {
		t.Fatalf("go-keyring imported outside internal/oskeyring: %v", offenders)
	}
}

func TestMemoryKeepsEntriesApartAndReportsMissing(t *testing.T) {
	m := NewMemory()
	if _, err := m.Get("svc", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty get: %v", err)
	}
	if err := m.Set("svc", "a", "one"); err != nil {
		t.Fatal(err)
	}
	if err := m.Set("svc", "b", "two"); err != nil {
		t.Fatal(err)
	}
	if v, _ := m.Get("svc", "a"); v != "one" {
		t.Fatalf("got %q", v)
	}
	if err := m.Delete("svc", "a"); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("svc", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if v, _ := m.Get("svc", "b"); v != "two" {
		t.Fatalf("deleting a removed b: %q", v)
	}
}
