package terminal

import (
	"strings"
	"testing"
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
