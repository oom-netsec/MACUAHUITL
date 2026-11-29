package terminal

import (
	"strings"
	"testing"
	"time"
)

// Un comando de configuración tecleado en exec (sin «conf t», un error frecuente) con una comilla desparejada antes de
// la clave o con NBSP: IOS lo rechaza con «% Invalid input», pero lo tecleado y su eco ya pasaron por la grabación. En
// exec también se suma lo que tapan Command y CutCommandV (solo suma: lo que ya se tapaba no cambia).
func TestComandoDeConfigEnExec(t *testing.T) {
	inv := "\r\n                ^\r\n% Invalid input detected at '^' marker.\r\n\r\nR1#"
	for _, cmd := range []string{`0" "0 enable secret Zq7Sa1`, "username u password Zq7Sa1", `x" username u secret Zq7Sa1`, `0" snmp-server community Zq7Sa1 RO`} {
		for _, porTecla := range []bool{false, true} {
			pasos := []paso{eq("\r\nR1#"), tec(cmd + "\r")}
			if porTecla {
				pasos = append(pasos[:1], porByteTec(cmd+"\r")...)
			}
			pasos = append(pasos, eq(cmd+inv), tec("show clock\r"), eq("show clock\r\n*10:00:00.000 UTC Fri Nov 28 2026\r\nR1#"))
			if s := sesionTA(pasos); strings.Contains(s, "Zq7") || !strings.Contains(s, "show clock") {
				t.Errorf("%q (por tecla=%v):\n%s", cmd, porTecla, s)
			}
		}
	}
	// Lo de exec que no es secreto sigue a la vista.
	// También las abreviaturas de exec cuya primera palabra parece una clave («co» de community, «te» de text): en un
	// comando de configuración tecleado en exec la clave nunca va primero.
	for _, cmd := range []string{"ping 10.0.0.1 repeat 5", "copy running-config tftp://10.0.0.5/r1.cfg", "traceroute 10.0.0.1", "dir flash:", "terminal length 0",
		"co ru st", "te mon", "te len 0", "te 10.0.0.1"} {
		s := sesionTA([]paso{eq("\r\nR1#"), tec(cmd + "\r"), eq(cmd + "\r\nTrying 10.0.0.1 ... Open\r\nR1#")})
		if strings.Contains(s, "MASKED") || strings.Count(s, cmd) < 1 {
			t.Errorf("%q tapado en exec:\n%s", cmd, s)
		}
	}
}

func porByteTec(s string) []paso {
	var out []paso
	for _, c := range []byte(s) {
		out = append(out, tec(string([]byte{c}))) // el byte tal cual, como lo manda la terminal
	}
	return out
}

// Un espacio Unicode de varios bytes tecleado tecla por tecla llega partido a mitad de carácter, y su eco también: lo
// tecleado sigue siendo el eco y el secreto se tapa, en exec y en config.
func TestEspacioUnicodePartidoEnBytes(t *testing.T) {
	for _, pr := range []string{"R1#", "R1(config)#"} {
		for _, sp := range []string{"\u00a0", "\u202f", "\u3000"} {
			cmd := "username u password" + sp + "Zq7Sa1"
			pasos := append([]paso{eq("\r\n" + pr)}, porByteTec(cmd+"\r")...)
			pasos = append(pasos, porByte(cmd+"\r\n"+pr)...)
			if s := sesionTA(pasos); strings.Contains(s, "Zq7") || !strings.Contains(s, ">>> username u password") {
				t.Errorf("%s %q:\n%s", pr, sp, s)
			}
		}
	}
}

// Un comando de configuración tecleado en exec con Tab (lo tecleado lleva «^I» y el eco trae la palabra completada) o
// con un retroceso justo tras el secreto (el eco trae «\b \b»): el eco sigue siendo el de lo tecleado y se tapa como en
// config.
func TestComandoDeConfigEnExecConTabYRetroceso(t *testing.T) {
	inv := "\r\n                ^\r\n% Invalid input detected at '^' marker.\r\n\r\nR1#"
	for _, c := range []struct{ nom, tecleado, eco string }{
		{"tab", `0" "0 ena` + "\t" + ` secret Zq7Sa1x` + "\r", `0" "0 enable secret Zq7Sa1x`},
		{"tab con espacio", `0" "0 ena` + "\t" + `secret Zq7Sa1x` + "\r", `0" "0 enable secret Zq7Sa1x`},
		{"dos tabs", `x" user` + "\t" + `u sec` + "\t" + `Zq7Sa1x` + "\r", `x" username u secret Zq7Sa1x`},
		{"retroceso", `0" "0 enable secret Zq7Sa1xX` + "\x7f\r", `0" "0 enable secret Zq7Sa1xX` + "\b \b"},
		{"retroceso nbsp", "username u password\u00a0Zq7Sa1xX\x7f\r", "username u password\u00a0Zq7Sa1xX\b \b"},
		{"tab y retroceso", `0" "0 ena` + "\t" + ` secret Zq7Sa1xQ` + "\x7f\r", `0" "0 enable secret Zq7Sa1xQ` + "\b \b"},
		{"tab y retroceso user", "user\tu password Zq7 Sa1xQ\x7f\r", "username u password Zq7 Sa1xQ\b \b"},
		{"tab al final", `0" "0 enable secret Zq7Sa1x lin` + "\t\r", `0" "0 enable secret Zq7Sa1x line  `},
	} {
		for _, pr := range []string{"R1#", "R1(config)#"} {
			s := sesionTA([]paso{eq("\r\n" + pr), tec(c.tecleado), eq(c.eco + inv), tec("show clock\r"), eq("show clock\r\n*10:00:00.000 UTC Fri Nov 28 2026\r\nR1#")})
			if strings.Contains(s, "Zq7") || !strings.Contains(s, "show clock") {
				t.Errorf("%s en %s:\n%s", c.nom, pr, s)
			}
		}
	}
}

// ecoExec con Tab: lo tecleado tiene que ser el comienzo del eco (un eco ajeno que solo lo contiene no cuenta), y un
// pegado con demasiados Tabs no se compara.
func TestEcoExecConTab(t *testing.T) {
	r := NewRecorder(&strings.Builder{}, nil)
	r.sent = []string{"sh^I run"}
	for _, c := range []struct {
		eco string
		es  bool
	}{{"show run", true}, {"sh run", true}, {"show  run", true}, {"show run  ", true}, {"xsh run", false}, {"show running", false}} {
		if got := r.ecoExec(c.eco, ""); got != c.es {
			t.Errorf("%q: %v", c.eco, got)
		}
	}
	r.sent = []string{strings.Repeat("a^I", ecoTabsMax+1)}
	if r.ecoExec(strings.Repeat("ab ", ecoTabsMax+1), "") {
		t.Error("un pegado con demasiados Tabs se comparó")
	}
}

// La revisión: lo que se suma por el Tab no entra en la memoria. Un valor del eco con Tab que se metiera en M₂ antes que
// los de la línea siguiente le cambiaría el orden a la red y dejaría a la vista un espacio de una frase.
func TestEcoConTabNoCambiaLaMemoria(t *testing.T) {
	s := sesionTA([]paso{eq("\r\nR1#"), tec("user\tu pass\tPa55 w0rd:\r"), eq("username u password Pa55 w0rd:\r\nR1(config)#"),
		tec("enable secret Pa55 w0rd.\r"), eq("enable secret Pa55 w0rd.\r\nR1(config)#"), eq("\r\nReply: Pa55 w0rd.\r\n")})
	if !strings.Contains(s, "Reply: <MASKED:secret>\n") {
		t.Errorf("%s", s)
	}
}

// El corte del eco con Tab se suma sobre la línea ya sumada: lo que la memoria tapó (también antes del primer marcador,
// la cabeza de una frase) sigue tapado.
func TestEcoConTabSobreLaSuma(t *testing.T) {
	for _, c := range []struct {
		mem      []string
		eco, ver string
	}{
		{[]string{"Zq7X2IR2", "Zq7X2IR2 q9z"}, `0" "0 Zq7X2IR2 q9z`, "q9z"},
		{[]string{"Zq7X2IR2", "abc1 Zq7X2IR2"}, `0" "0 abc1 Zq7X2IR2`, "abc1"},
	} {
		var b strings.Builder
		r := NewRecorder(&b, func() time.Time { return time.Unix(0, 0).UTC() })
		r.Output([]byte("R1#\r\n")) // un prompt sin pendientes vacía la memoria: se carga después
		r.secrets, r.win = c.mem, 5
		r.Output([]byte("R1#"))
		r.Input([]byte(c.eco + " ena\t secret Zq7Sa1x\r"))
		r.Output([]byte(c.eco + " enable secret Zq7Sa1x\r\nR1#"))
		r.Close()
		if out := b.String(); strings.Contains(out, c.ver) || strings.Contains(out, "Zq7") {
			t.Errorf("%v:\n%s", c.mem, out)
		}
	}
}
