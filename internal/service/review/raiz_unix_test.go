//go:build unix

package review

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/oom-netsec/MACUAHUITL/internal/sys"
)

func esperaError(t *testing.T, p, razon string) {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, _, err := run(t, t.Context(), p); done <- err }()
	select {
	case err := <-done:
		if status.Code(err) != codes.InvalidArgument || reason(err) != razon {
			t.Fatalf("%v (%s)", err, reason(err))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("colgó")
	}
}

func TestRaizFIFORechazada(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "tuberia")
	if err := sys.Mkfifo(f); err != nil {
		t.Skip(err)
	}
	esperaError(t, f, "review.err.not_regular")
	z := filepath.Join(d, "x.zip")
	sys.Mkfifo(z)
	esperaError(t, z, "review.err.not_regular")
	// un enlace a una FIFO se resuelve y se rechaza igual
	l := filepath.Join(d, "ln")
	os.Symlink(f, l)
	esperaError(t, l, "review.err.not_regular")
}

func TestRaizEnlaceACarpeta(t *testing.T) {
	d := carpeta(t)
	l := filepath.Join(t.TempDir(), "enlace")
	if err := os.Symlink(d, l); err != nil {
		t.Skip(err)
	}
	st, _, err := run(t, t.Context(), l)
	if err != nil || len(st.out) != 3 {
		t.Fatalf("%v %d", err, len(st.out))
	}
}

func TestRaizSinPermisoDeLectura(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lee todo")
	}
	d := filepath.Join(t.TempDir(), "cerrada")
	os.Mkdir(d, 0o700)
	os.Chmod(d, 0)
	defer os.Chmod(d, 0o700)
	esperaError(t, d, "review.err.unreadable")
}
