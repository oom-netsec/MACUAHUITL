package mask

import (
	"strings"
	"testing"
)

func TestLineSpans(t *testing.T) {
	var s Stream
	// un secreto a la vista: un tramo con su tipo, en bytes del original
	raw := "enable secret 5 $1$abcd$XyZ123\n"
	sp := s.LineSpans(raw)
	if len(sp) != 1 || sp[0].Kind != "enable-secret" || raw[sp[0].Start:sp[0].Start+sp[0].Len] != "$1$abcd$XyZ123" {
		t.Fatalf("tramos: %+v", sp)
	}
	// ya tapado: ningún tramo
	if sp := s.LineSpans("enable secret 5 <MASKED:enable-secret>\n"); len(sp) != 0 {
		t.Fatalf("marcador previo contado: %+v", sp)
	}
	// línea sin secretos
	if sp := s.LineSpans("hostname R1\n"); len(sp) != 0 {
		t.Fatalf("falso tramo: %+v", sp)
	}
	// cuerpo de una llave privada: cada línea es un tramo private-key
	for i, l := range []string{"-----BEGIN RSA PRIVATE KEY-----\n", "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n", "-----END RSA PRIVATE KEY-----\n"} {
		sp := s.LineSpans(l)
		if len(sp) == 0 || sp[0].Kind != "private-key" {
			t.Fatalf("llave línea %d: %+v", i, sp)
		}
	}
}

func TestLineSpansMezcla(t *testing.T) {
	var s Stream
	raw := "snmp-server host 10.0.0.1 version 2c <MASKED:snmp-community>\nusername a secret 9 Abc123xyzSecret\n"
	var n int
	for _, l := range splitLines(raw) {
		n += len(s.LineSpans(l))
	}
	if n != 1 {
		t.Fatalf("esperaba 1 tramo, hubo %d", n)
	}
}

func splitLines(s string) (o []string) {
	for len(s) > 0 {
		i := 0
		for i < len(s) && s[i] != '\n' {
			i++
		}
		if i < len(s) {
			i++
		}
		o, s = append(o, s[:i]), s[i:]
	}
	return
}

// un marcador que ya venía en la línea más un secreto nuevo: un solo tramo, sobre el secreto nuevo
func TestLineSpansMarcadorPrevioYSecretoNuevo(t *testing.T) {
	var s Stream
	raw := "snmp-server user U G v3 auth sha <MASKED:snmp-auth> priv aes 128 PrivKey123\n"
	sp := s.LineSpans(raw)
	if len(sp) != 1 || raw[sp[0].Start:sp[0].Start+sp[0].Len] != "PrivKey123" {
		t.Fatalf("%+v", sp)
	}
}

// el tipo de reserva viene del archivo si el marcador ya estaba: solo vale un tipo con forma de tipo
func TestLineSpansTipoSaneado(t *testing.T) {
	var s Stream
	raw := "x <MASKED:Hunter2 \x1b]52;> y\n"
	for _, sp := range s.LineSpans(raw) {
		if strings.ContainsAny(sp.Kind, "H \x1b]") {
			t.Fatalf("%q", sp.Kind)
		}
	}
	if kindOK("Hunter2") || !kindOK("enable-secret") || kindOK("") || kindOK(strings.Repeat("a", 41)) {
		t.Fatal("kindOK")
	}
}

func TestLineSpansCadenaEsCertificado(t *testing.T) {
	var s Stream
	for _, l := range []string{"crypto pki certificate chain TP-1\n", " certificate self-signed 01\n", "  3082032A 30820212\n", "\n", "  \tquit\n"} {
		sp := s.LineSpans(l)
		if len(sp) != 1 || sp[0].Kind != KindCertificate {
			t.Fatalf("%q: %+v", l, sp)
		}
	}
	if sp := s.LineSpans("hostname R1\n"); sp != nil {
		t.Fatalf("%+v", sp)
	}
}
