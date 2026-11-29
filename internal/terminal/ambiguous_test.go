package terminal

import (
	"strings"
	"testing"
)

// IOS repite lo tecleado en «% Ambiguous command:  "…"» (y en «% Invalid input» con el comando citado). Con el valor
// pegado a una comilla la red por contenido (palabra entera) no lo encontraba: el secreto salía en esa línea aunque >>>
// y el eco lo taparan.
func TestAmbiguousNoRepiteElSecreto(t *testing.T) {
	for _, cmd := range []string{`enable secret "Zq7Sa1`, `username u password "ab cd Zq7Sa1`, `"0000 enable password Zq7Sa1`,
		`0" "0000 enable secret "Zq7Sa1`, `snmp-server community "Zq7Sa1" RO`} {
		for _, resp := range []string{"% Ambiguous command:  \"" + cmd + "\"", "% Ambiguous command: \"" + cmd + "\""} {
			s := sesionTA([]paso{eq("\r\nR1(config)#"), tec(cmd + "\r"), eq(cmd + "\r\n" + resp + "\r\nR1(config)#")})
			if strings.Contains(s, "Zq7") {
				t.Errorf("%q:\n%s", cmd, s)
			}
		}
	}
}
