package fileserve

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pkg/sftp"
)

// Un servidor «ssh» atiende scp y sftp en el mismo puerto con la misma credencial; cada transferencia dice cuál usó.
func TestSSHUnificadoAtiendeSCPySFTP(t *testing.T) {
	pub := realTemp(t)
	os.WriteFile(filepath.Join(pub, "img.bin"), []byte("imagen"), 0o600)
	s, r := startCfg(t, Config{Proto: "ssh", FromDir: pub})
	if r.User == "" || len(r.Pass) < 12 || len(r.Fingerprints) != 2 {
		t.Fatalf("ready = %+v", r)
	}
	c := mustDial(t, s.addr, r)
	if got, err := scpDownload(c, "img.bin"); err != nil || string(got) != "imagen" {
		t.Fatalf("scp: %q %v", got, err)
	}
	cl, err := sftp.NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	f, err := cl.Open("img.bin")
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	if _, err := f.Read(b); err != nil || string(b) != "imagen" {
		t.Fatalf("sftp: %q %v", b, err)
	}
	f.Close()
	cl.Close()
	var protos []string
	for _, x := range s.waitTransfers(t, 2) {
		protos = append(protos, x.Proto)
	}
	if j := strings.Join(protos, ","); j != "scp,sftp" {
		t.Fatalf("subprotocolos = %s", j)
	}
}

// scp y sftp siguen abriendo solo el suyo: quien pide uno no expone el otro.
func TestSSHUnSoloSubprotocolo(t *testing.T) {
	pub := realTemp(t)
	os.WriteFile(filepath.Join(pub, "img.bin"), []byte("imagen"), 0o600)
	s, r := startCfg(t, Config{Proto: "scp", FromDir: pub})
	if _, err := sftp.NewClient(mustDial(t, s.addr, r)); err == nil {
		t.Error("un servidor scp aceptó el subsistema sftp")
	}
	s2, r2 := startCfg(t, Config{Proto: "sftp", FromDir: pub})
	if _, err := scpDownload(mustDial(t, s2.addr, r2), "img.bin"); err == nil {
		t.Error("un servidor sftp aceptó exec scp")
	}
}

// El hint del servidor «ssh» trae las dos órdenes con la misma credencial; el de scp, solo la suya.
func TestSSHUnificadoHint(t *testing.T) {
	r := Ready{Addr: "10.0.0.5:22", User: "mac", Pass: "pw"}
	h := ServerHint(Config{Proto: "ssh", Write: true}, r, []string{"a.bin"})
	for _, w := range []string{"copy scp://mac@10.0.0.5/a.bin", "copy sftp://mac@10.0.0.5/a.bin", "copy running-config scp://", "copy running-config sftp://", "cliente SFTP"} {
		if !strings.Contains(h, w) {
			t.Errorf("falta %q en:\n%s", w, h)
		}
	}
	if h := ServerHint(Config{Proto: "scp"}, r, []string{"a.bin"}); strings.Contains(h, "sftp://") {
		t.Errorf("el hint de scp ofrece sftp:\n%s", h)
	}
}
