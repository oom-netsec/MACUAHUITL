package fileserve

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/oom-netsec/MACUAHUITL/internal/diag/listen"
)

// Solo se reintenta el arranque de FTP con el rango pasivo por omisión cuando falla un bind (Hyper-V/WinNAT en Windows).
func TestReintentaPasivo(t *testing.T) {
	bind := listen.Bind("fileserve", &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EACCES)}, 49690)
	ftp := Config{Proto: "ftp"}
	for _, c := range []struct {
		c    Config
		err  error
		want bool
	}{
		{ftp, bind, true},
		{Config{Proto: "http"}, bind, false},
		{Config{Proto: "ftp", PassivePorts: [2]uint16{2000, 2001}}, bind, false},
		{ftp, errors.New("fileserve: otra cosa"), false},
		{ftp, nil, false},
	} {
		if got := reintentaPasivo(c.c, c.err); got != c.want {
			t.Errorf("%s %v %v: %v, quiero %v", c.c.Proto, c.c.PassivePorts, c.err, got, c.want)
		}
	}
}

// serveListo arranca Serve en 127.0.0.1:0 y espera a que escuche. FTP sin rango pasivo usa el puerto de control +1…+32, y
// en Windows ese rango puede caer entero en los puertos que reservan Hyper-V/WinNAT (WSAEACCES): Serve falla antes de
// escuchar y se prueba con otro puerto de control. Cualquier otro error es de la prueba.
func serveListo(t *testing.T, ctx context.Context, c Config) (chan error, Ready) {
	t.Helper()
	c.Addr = "127.0.0.1:0"
	for i := 0; ; i++ {
		done, ready := make(chan error, 1), make(chan Ready, 1)
		c.OnReady = func(r Ready) { ready <- r }
		go func(c Config) { done <- Serve(ctx, c) }(c)
		select {
		case r := <-ready:
			return done, r
		case err := <-done:
			if i < 20 && reintentaPasivo(c, err) {
				continue
			}
			t.Fatal(err)
		}
	}
}

func reintentaPasivo(c Config, err error) bool {
	var en syscall.Errno
	return c.Proto == "ftp" && c.PassivePorts == [2]uint16{} && errors.As(err, &en)
}
