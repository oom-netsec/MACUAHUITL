package iosxe

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/oom-netsec/MACUAHUITL/internal/platform"
	"github.com/oom-netsec/MACUAHUITL/internal/secret"
)

// FTD: con el «>» de cola en el búfer, untilIdle espera calma (quiet). Si el flujo se cierra o vence ctx en esa espera,
// el error llega a quien llamó; antes la vuelta seguía sin leer y giraba sin fin, más allá de cualquier tope (#390).
func TestFTDCierreEnLaCalmaNoSeCuelga(t *testing.T) {
	r, w, stop := fakeDevice([][]byte{[]byte("> "), []byte("show version\r\n>")}, false)
	defer stop()
	d := New()
	defer d.Close()
	err := d.Open(context.Background(), r, w, secret.New([]byte("en")))
	if !errors.Is(err, platform.ErrClosed) {
		t.Fatalf("Open = %v, quiero ErrClosed", err)
	}
}

func TestFTDCtxEnLaCalmaNoSeCuelga(t *testing.T) {
	r, w, stop := fakeDevice([][]byte{[]byte("> "), []byte("show version\r\n>")}, true) // callado: nunca cierra
	defer stop()
	d := New()
	defer d.Close()
	ctx, cancel := context.WithCancel(context.Background())
	// La 2.ª escritura es el Enter de cola de FTD: desde ahí untilIdle espera la calma tras el «>».
	err := d.Open(ctx, r, &cancelEn{w: w, en: 2, cancel: cancel}, secret.New([]byte("en")))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Open = %v, quiero context.Canceled", err)
	}
}

// cancelEn pasa cada escritura a w y cancela en la número en.
type cancelEn struct {
	w      io.Writer
	n, en  int
	cancel context.CancelFunc
}

func (c *cancelEn) Write(p []byte) (int, error) {
	if c.n++; c.n == c.en {
		c.cancel()
	}
	return c.w.Write(p)
}
