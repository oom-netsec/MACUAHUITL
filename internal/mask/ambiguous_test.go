package mask

import (
	"strings"
	"testing"
)

// La línea de error de IOS que repite lo tecleado («% Ambiguous command:  "…"», también «% Unknown command» y la de
// «% Invalid input» que lo cita) no deja ver el valor aunque una comilla desparejada rompa la lectura entre comillas.
func TestErrorQueCitaElComando(t *testing.T) {
	for _, l := range []string{`% Ambiguous command:  ""0000 enable password Zq7Sa1"`, `% Ambiguous command: "0" "0000 enable secret "Zq7Sa1"`,
		`% Unknown command: "x" username u secret "Zq7Sa1"`, `% Ambiguous command: '"0 snmp-server community Zq7Sa1 RO'`} {
		o, _ := Apply("ios", l+"\n")
		var st Stream
		s, _ := st.Line(l + "\n")
		for _, x := range []string{o, s} {
			if strings.Contains(x, "Zq7") {
				t.Errorf("%q:\n%s", l, x)
			}
		}
	}
	// Sin secreto, la línea queda igual.
	l := `% Ambiguous command:  "sh ip int"`
	var st Stream
	if s, _ := st.Line(l + "\n"); s != l+"\n" {
		t.Errorf("tapó de más: %q", s)
	}
}
