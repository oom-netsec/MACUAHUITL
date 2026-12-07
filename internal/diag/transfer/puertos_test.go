package transfer

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/oom-netsec/MACUAHUITL/internal/diag/fileserve"
	"github.com/oom-netsec/MACUAHUITL/internal/diag/listen"
)

// Solo se reintenta el arranque de FTP con el rango pasivo por omisión cuando falla un bind (Hyper-V/WinNAT en Windows).
func TestReintentaPasivo(t *testing.T) {
	bind := listen.Bind("fileserve", &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EACCES)}, 49690)
	ftp := fileserve.Config{Proto: "ftp"}
	for _, c := range []struct {
		c    fileserve.Config
		err  error
		want bool
	}{
		{ftp, bind, true},
		{fileserve.Config{Proto: "http"}, bind, false},
		{fileserve.Config{Proto: "ftp", PassivePorts: [2]uint16{2000, 2001}}, bind, false},
		{ftp, errors.New("fileserve: otra cosa"), false},
	} {
		if got := reintentaPasivo(c.c, c.err); got != c.want {
			t.Errorf("%s %v %v: %v, quiero %v", c.c.Proto, c.c.PassivePorts, c.err, got, c.want)
		}
	}
}

func reintentaPasivo(c fileserve.Config, err error) bool {
	var en syscall.Errno
	return c.Proto == "ftp" && c.PassivePorts == [2]uint16{} && errors.As(err, &en)
}
