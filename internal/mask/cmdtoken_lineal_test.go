package mask

import (
	"strings"
	"testing"
)

// Una línea armada con miles de modificadores que llevan operando («password level password level …») hacía que cada
// palabra clave recorriera hasta el fin: cuadrático (128 KB de un syslog CFGLOG tardaban 8 s). Un equipo hostil la
// manda en un syslog o en un eco y congela la grabación. Tras 32 modificadores se tapa desde la palabra clave hasta el
// fin y se deja de buscar: cada clave da a lo más 32 pasos. Se prueba el comportamiento del tope, no el reloj.
func TestCmdTokenTope(t *testing.T) {
	cola := strings.Repeat("level x ", 40) + "Zq7z"
	if c, _ := Command("password " + cola); c != "password <MASKED:secret>" {
		t.Errorf("Command: el tope no tapó desde la palabra clave: %q", c)
	}
	if c, _ := Command("password " + strings.Repeat("level x ", 10) + "Zq7z"); c != "password "+strings.Repeat("level x ", 10)+"<MASKED:secret>" {
		t.Errorf("Command bajo el tope cambió: %q", c)
	}
	l := "%PARSER-5-CFGLOG_LOGGEDCMD: User:x logged command:password " + cola
	for nom, out := range map[string]string{"Cmd": Cmd("ios", l), "Apply": func() string { o, _ := Apply("ios", l+"\n"); return o }()} {
		if strings.Contains(out, "Zq7") || strings.Contains(out, "level x level") {
			t.Errorf("%s: %q", nom, out)
		}
	}
	// La forma hostil entera pasa (sin medir tiempo: el tope acota los pasos) y no deja nada a la vista tras una clave.
	if c, _ := Command(strings.Repeat("password level ", 8800) + "Zq7z"); strings.Contains(c, "Zq7") {
		t.Error("forma hostil: valor visible")
	}
}

// Sin reloj: los pasos de la búsqueda del valor crecen como la entrada (×4 con 4 veces más modificadores), no como su
// cuadrado (×16), en las formas hostiles conocidas.
func TestCmdTokenPasosLineales(t *testing.T) {
	pasos := 0
	stepHook = func() { pasos++ }
	t.Cleanup(func() { stepHook = nil })
	for _, forma := range []string{"password level ", "secret address ", "key hostname ", "password 0 ", "auth 1 ", "password ipv6 "} {
		var n [2]int
		for k, rep := range []int{500, 2000} {
			pasos = 0
			Command(strings.Repeat(forma, rep))
			Command(`0" ` + strings.Repeat(forma, rep)) // también la lectura por espacios
			n[k] = pasos
		}
		if n[1] > 5*n[0]+100 {
			t.Errorf("%q: %d pasos con 500 y %d con 2000 (más que lineal)", forma, n[0], n[1])
		}
	}
}
