package workload

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func ptr[T any](v T) *T { return &v }

func assertEqual[T any](t *testing.T, got, want T, context ...any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%sgot  %#v\nwant %#v", label(context), got, want)
	}
}

func assertError(t *testing.T, err error, want string, context ...any) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Fatalf("%serror %v, want %q", label(context), err, want)
	}
}

func label(context []any) string {
	if len(context) == 0 {
		return ""
	}
	return fmt.Sprint(context...) + ": "
}

// hasPair reports whether args has value right after flag.
func hasPair(args []string, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm() | info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)
}

func repeat(s string, n int) []string {
	return slices.Repeat([]string{s}, n)
}
