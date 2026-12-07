package transfer

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/status"

	v1 "github.com/oom-netsec/MACUAHUITL/gen/macuahuitl/v1"
	"github.com/oom-netsec/MACUAHUITL/internal/diag/listen/listentest"
)

// Solo se reintenta FTP en :0 con el rango pasivo por omisión, y solo si lo que falló fue abrir un puerto.
func TestReintentaPasivo(t *testing.T) {
	s, _ := newTest(t)
	busy := listentest.Busy(t, "tcp")
	bind := s.StartServer(&v1.StartServerRequest{Protocol: "ftp", Listen: busy, FromDir: t.TempDir()}, &fakeStream{ctx: t.Context(), out: make(chan *v1.StartServerResponse, 8)})
	if bind == nil {
		t.Fatal("el puerto ocupado no dio error")
	}
	ftp := &v1.StartServerRequest{Protocol: "ftp", Listen: "127.0.0.1:0"}
	for _, c := range []struct {
		req  *v1.StartServerRequest
		err  error
		want bool
	}{
		{ftp, bind, true},
		{&v1.StartServerRequest{Protocol: "http", Listen: "127.0.0.1:0"}, bind, false},
		{&v1.StartServerRequest{Protocol: "ftp", Listen: busy}, bind, false},
		{&v1.StartServerRequest{Protocol: "ftp", Listen: "127.0.0.1:0", PassivePortMin: 2000, PassivePortMax: 2001}, bind, false},
		{ftp, errors.New("otra cosa"), false},
	} {
		if got := reintentaPasivo(c.req, c.err); got != c.want {
			t.Errorf("%v %v: %v, quiero %v", c.req, c.err, got, c.want)
		}
	}
}

// reintentaPasivo: FTP en :0 sin rango pasivo usa el puerto de control +1…+32, y en Windows ese rango puede caer entero
// en los puertos que reservan Hyper-V/WinNAT: el arranque falla al abrir un puerto y se prueba con otro de control.
func reintentaPasivo(req *v1.StartServerRequest, err error) bool {
	if req.GetProtocol() != "ftp" || !strings.HasSuffix(req.GetListen(), ":0") || req.GetPassivePortMin() != 0 || req.GetPassivePortMax() != 0 {
		return false
	}
	for _, d := range status.Convert(err).Details() {
		if ei, ok := d.(*errdetails.ErrorInfo); ok {
			switch ei.Reason {
			case "fileserve.err.port_in_use", "fileserve.err.port_denied", "fileserve.err.port_denied_linux", "fileserve.err.port_denied_win":
				return true
			}
		}
	}
	return false
}
