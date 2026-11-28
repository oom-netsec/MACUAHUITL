package transfer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/oom-netsec/MACUAHUITL/gen/macuahuitl/v1"
	"github.com/oom-netsec/MACUAHUITL/internal/secret"
	"github.com/oom-netsec/MACUAHUITL/internal/vault"
)

// Un servidor «ssh» atiende scp y sftp con una sola credencial: el núcleo responde protocol=ssh, y cada transferencia,
// sesión y línea de auditoría dice qué subprotocolo usó.
func TestServidorSSHUnificado(t *testing.T) {
	s, d := newTest(t)
	v := d.CreateVault()
	pub := t.TempDir()
	os.WriteFile(filepath.Join(pub, "r1.cfg"), []byte("hostname r1"), 0o600)
	run := startServer(t, s, &v1.StartServerRequest{Protocol: "ssh", Listen: "127.0.0.1:0", FromDir: pub, Allow: []string{"127.0.0.1"}})
	rd := run.ready
	if rd.Protocol != "ssh" || rd.Subprotocol != "" || rd.User == "" || len(rd.Fingerprints) == 0 {
		t.Fatalf("ready = %+v", rd)
	}
	id, _ := v.Put(vault.Credential{Label: "srv", Username: rd.User, Password: secret.New([]byte(rd.Password))})
	for _, sch := range []string{"scp", "sftp"} {
		var err error
		for _, fp := range rd.Fingerprints {
			if _, err = s.Get(context.Background(), &v1.GetRequest{Url: sch + "://" + rd.Listening + "/r1.cfg", CredentialId: id, DestDir: t.TempDir(),
				AcceptedHostKeyFingerprints: []string{fp}, TimeoutSeconds: 10}); err == nil {
				break
			}
		}
		if err != nil {
			t.Fatalf("%s: %v", sch, err)
		}
	}
	got := run.transfers(t, 2)
	for i, sub := range []string{"scp", "sftp"} {
		if got[i]["Proto"] != "ssh" || got[i]["Subprotocol"] != sub {
			t.Errorf("transferencia %d = %v", i, got[i])
		}
	}
	r := listSessions(t, s, rd.ServerId)
	if len(r.Sessions) != 2 {
		t.Fatalf("sesiones = %+v", r.Sessions)
	}
	for _, x := range r.Sessions {
		if x.Protocol != "ssh" || x.Subprotocol != "scp" && x.Subprotocol != "sftp" || x.Subprotocol == r.Sessions[0].Subprotocol && x != r.Sessions[0] {
			t.Errorf("sesión = %+v", x)
		}
	}
	a := d.AuditText()
	for _, w := range []string{"proto=ssh read_from", "proto=ssh sub=scp", "proto=ssh sub=sftp"} {
		if !strings.Contains(a, w) {
			t.Errorf("falta %q en la auditoría", w)
		}
	}
}

// scp y sftp siguen abriendo solo el suyo, pero el núcleo responde ssh con el subprotocolo encendido.
func TestServidorSCPRespondeSSH(t *testing.T) {
	s, _ := newTest(t)
	for _, sub := range []string{"scp", "sftp"} {
		run := startServer(t, s, &v1.StartServerRequest{Protocol: sub, Listen: "127.0.0.1:0", FromDir: t.TempDir()})
		if run.ready.Protocol != "ssh" || run.ready.Subprotocol != sub {
			t.Errorf("%s: ready = %s/%s", sub, run.ready.Protocol, run.ready.Subprotocol)
		}
		l, _ := s.ListServers(context.Background(), &v1.ListServersRequest{})
		for _, x := range l.Servers {
			if x.ServerId == run.ready.ServerId && (x.Protocol != "ssh" || x.Subprotocol != sub) {
				t.Errorf("%s: ListServers = %s/%s", sub, x.Protocol, x.Subprotocol)
			}
		}
		run.stop()
		<-run.done
		run.done <- nil // para el t.Cleanup de startServer
	}
}

// expires (unix ms) = arranque + duración efectiva, en ready y en ListServers.
func TestServidorExpira(t *testing.T) {
	s, _ := newTest(t)
	for _, c := range []struct {
		pedido int32
		dur    time.Duration
	}{{0, 30 * time.Minute}, {600, 10 * time.Minute}, {100 * 3600, 24 * time.Hour}} {
		run := startServer(t, s, &v1.StartServerRequest{Protocol: "http", Listen: "127.0.0.1:0", FromDir: t.TempDir(), DurationSeconds: c.pedido})
		l, _ := s.ListServers(context.Background(), &v1.ListServersRequest{})
		for _, x := range l.Servers {
			if x.ServerId != run.ready.ServerId {
				continue
			}
			if d := time.Duration(x.Expires-x.StartedUnix*1000) * time.Millisecond; d < c.dur || d >= c.dur+time.Second || x.Expires != run.ready.Expires {
				t.Errorf("pedido %d: expires-started = %v (ready %d, list %d)", c.pedido, d, run.ready.Expires, x.Expires)
			}
		}
		run.stop()
		<-run.done
		run.done <- nil
	}
}

// RedirectHint conoce ssh (estándar 22) igual que scp y sftp.
func TestRedirectHintSSH(t *testing.T) {
	s, _ := newTest(t)
	r, err := s.RedirectHint(context.Background(), &v1.RedirectHintRequest{Protocol: "ssh", Port: 2222, Ip: "10.0.0.5"})
	if err != nil || r.StandardPort != 22 {
		t.Fatalf("%+v %v", r, err)
	}
}

// Un rechazo después de elegir el subprotocolo (escritura apagada, por scp y por sftp) lo dice; scp y sftp no se mezclan
// en un mismo grupo; el cierre se audita como ssh y legacy_ssh se audita también si se pidió con scp.
func TestServidorSSHRechazosConSubprotocolo(t *testing.T) {
	s, d := newTest(t)
	v := d.CreateVault()
	pub, local := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(pub, "r1.cfg"), []byte("hostname r1"), 0o600)
	os.WriteFile(filepath.Join(local, "sube.cfg"), []byte("x"), 0o600)
	run := startServer(t, s, &v1.StartServerRequest{Protocol: "ssh", Listen: "127.0.0.1:0", FromDir: pub, Allow: []string{"127.0.0.1"}})
	rd := run.ready
	id, _ := v.Put(vault.Credential{Label: "srv", Username: rd.User, Password: secret.New([]byte(rd.Password))})
	for _, sch := range []string{"scp", "sftp"} {
		for _, fp := range rd.Fingerprints {
			s.Put(context.Background(), &v1.PutRequest{Url: sch + "://" + rd.Listening + "/sube.cfg", FromDir: local, Name: "sube.cfg", CredentialId: id,
				AcceptedHostKeyFingerprints: []string{fp}, TimeoutSeconds: 10})
		}
	}
	subs := map[string]bool{}
	for _, m := range run.transfers(t, 2) {
		if m["Proto"] != "ssh" || m["Cause"] != "write_disabled" {
			t.Errorf("transfer_json = %v", m)
		}
		sub, _ := m["Subprotocol"].(string)
		subs[sub] = true
	}
	if !subs["scp"] || !subs["sftp"] {
		t.Errorf("subprotocolos en transfer_json = %v", subs)
	}
	r := listSessions(t, s, rd.ServerId)
	got := map[string]int64{}
	for _, x := range r.Rejections {
		if x.Protocol != "ssh" || x.Cause != "write_disabled" {
			t.Errorf("rechazo = %+v", x)
		}
		got[x.Subprotocol] += x.Count
	}
	if len(got) != 2 || got["scp"] == 0 || got["sftp"] == 0 {
		t.Errorf("grupos por subprotocolo = %v", got)
	}
	run.stop()
	<-run.done
	run.done <- nil
	leg := startServer(t, s, &v1.StartServerRequest{Protocol: "scp", Listen: "127.0.0.1:0", FromDir: pub, LegacySsh: true})
	leg.stop()
	<-leg.done
	leg.done <- nil
	a := d.AuditText()
	for _, w := range []string{"proto=ssh sub=scp read_from", "legacy_ssh=true"} {
		if !strings.Contains(a, w) {
			t.Errorf("falta %q en la auditoría", w)
		}
	}
	if strings.Contains(a, "proto=scp") || strings.Contains(a, "proto=sftp") {
		t.Errorf("la auditoría dice scp o sftp como protocolo:\n%s", a)
	}
}
