package mask

import (
	"strings"
	"testing"
)

// Cada regla aporta al filtro previo una palabra obligatoria: una regla nueva sin ninguna (solo clases, comodines u
// opcionales) haría que el filtro no pudiera excluir nada por ella, y falla aquí para decidir a mano qué hacer.
func TestFiltroPrevioConoceCadaRegla(t *testing.T) {
	for _, r := range iosRules {
		if len(requiredWords(r.re.String())) == 0 {
			t.Errorf("la regla %q no aporta palabra obligatoria al filtro previo: %s", r.kind, r.re)
		}
	}
}

// Si la copia por espacios repetidos tapa algo en una línea, el filtro previo la deja pasar: nunca deja sin la 2.ª pasada
// una línea en la que sí tapaba. Sobre las tablas de casos del paquete (huecos, AireOS, ASA, ISE) con espacios dobles y
// tabuladores entre las palabras.
func TestFiltroPrevioNoDejaFueraUnSecreto(t *testing.T) {
	var lines []string
	for _, c := range huecoCases {
		lines = append(lines, strings.Split(c.in, "\n")...)
	}
	for _, cs := range [][]struct{ in, want string }{aireosCases, asaCases, iseCases} {
		for _, c := range cs {
			lines = append(lines, strings.Split(c.in, "\n")...)
		}
	}
	lines = append(lines, "enable secret Zq7a", "username u password 0 Zq7a", "snmp-server community Zq7a RO", "tacacs-server key 7 Zq7a",
		" authentication key eigrp 100 0 Zq7a key-id 1", "snmp-server user U G v3 auth sha-2 256 Zq7a priv aes 256 Zq7b", "enable secret ftp://u:pw@h/Zq7a")
	chain := func(p string) func(string) string {
		return func(n string) string {
			st := Stream{Platform: p}
			o, _ := st.line1(n + "\n")
			return strings.TrimSuffix(o, "\n")
		}
	}
	for _, l := range lines {
		ind := len(l) - len(strings.TrimLeft(l, " \t"))
		for _, sep := range []string{"  ", "\t", " \t "} {
			v := l[:ind] + strings.ReplaceAll(l[ind:], " ", sep)
			for _, p := range []string{"ios-xe", "asa", "aireos", "ise"} {
				if len(twinSpans(v, chain(p))) > 0 && !secretHint(v) {
					t.Errorf("el filtro deja fuera %q (%s), y la copia tapaba algo", v, p)
				}
			}
		}
	}
	// Y sí excluye las filas de tabla.
	for _, l := range []string{"  10    0011.2233.4455    DYNAMIC     Gi1/0/1", "O        10.1.1.0/24 [110/2] via 10.0.0.1, 00:01:02, GigabitEthernet0/1"} {
		if secretHint(l) {
			t.Errorf("el filtro no excluye la fila %q", l)
		}
	}
}

// \v y \f no separan palabras para la cita ni el diff, y una abreviatura («ena\vsec») no trae palabra de pista: esas líneas
// pasan el filtro siempre (ninguna tabla trae \v ni \f).
func TestFiltroPrevioDejaPasarVF(t *testing.T) {
	for _, l := range []string{"\"ena\vsec Zq7a", "x \"ena\vsec Zq7a\"", " action 1 cli comm \"ena\vsec Zq7a\"", "+ena\vsec Zq7a", "ERROR: \"ena\vsec Zq7a\"", "\"a\fse Zq7a"} {
		for _, p := range fuzzPlatforms {
			if o, _ := Apply(p, l+"\n"); strings.Contains(o, "Zq7") {
				t.Errorf("%q (%s): %q", l, p, o)
				break
			}
		}
	}
}

// El filtro por regla usa un conjunto fijo: si iosRules crece más allá, corre sin filtro (y esta prueba avisa).
func TestFiltroPorReglaCabe(t *testing.T) {
	if len(iosRules) > maxReglas {
		t.Errorf("iosRules tiene %d reglas: subir maxReglas (%d)", len(iosRules), maxReglas)
	}
}
