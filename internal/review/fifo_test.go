//go:build linux

package review

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/oom-netsec/MACUAHUITL/internal/sys"
)

// Un archivo que cambia por una tubería entre el recorrido y el open no traba la revisión.
func TestFIFOEntreChequeoYOpen(t *testing.T) {
	d := t.TempDir()
	fp := write(t, d, "a.txt", "hostname R1\n")
	antesDeAbrir = func(p string) {
		if p == fp {
			os.Remove(fp)
			if err := sys.Mkfifo(fp); err != nil {
				t.Error(err)
			}
		}
	}
	defer func() { antesDeAbrir = nil }()
	done := make(chan map[string]File, 1)
	go func() {
		got := map[string]File{}
		Run(context.Background(), d, "", func(f File) { got[f.Name] = f })
		done <- got
	}()
	select {
	case got := <-done:
		if got["a.txt"].SkippedCode != SkipUnreadable {
			t.Fatalf("%+v", got)
		}
	case <-time.After(time.Minute): // red de seguridad: el camino bueno vuelve al instante; sin ella una regresión cuelga
		if w, err := os.OpenFile(fp, os.O_WRONLY, 0); err == nil {
			w.Close()
		}
		t.Fatal("el open se trabó en la tubería")
	}
}

// Lo mismo con un .zip, y con un enlace a un archivo de afuera: no se sigue.
func TestCambioEntreChequeoYOpen(t *testing.T) {
	d := t.TempDir()
	afuera := write(t, t.TempDir(), "secreto.txt", "enable secret 5 "+secreto+"\n")
	zp := write(t, d, "a.zip", "x")
	ln := write(t, d, "b.txt", "hostname R1\n")
	antesDeAbrir = func(p string) {
		switch p {
		case zp:
			os.Remove(zp)
			sys.Mkfifo(zp)
		case ln:
			os.Remove(ln)
			os.Symlink(afuera, ln)
		}
	}
	defer func() { antesDeAbrir = nil }()
	done := make(chan map[string]File, 1)
	go func() {
		got := map[string]File{}
		Run(context.Background(), d, "", func(f File) { got[f.Name] = f })
		done <- got
	}()
	select {
	case got := <-done:
		if got["a.zip"].SkippedCode != SkipUnreadable || got["b.txt"].SkippedCode != SkipUnreadable || len(got["b.txt"].Findings) != 0 {
			t.Fatalf("%+v", got)
		}
	case <-time.After(time.Minute): // red de seguridad, como arriba
		if w, err := os.OpenFile(zp, os.O_WRONLY, 0); err == nil {
			w.Close()
		}
		t.Fatal("el open se trabó en la tubería")
	}
}
