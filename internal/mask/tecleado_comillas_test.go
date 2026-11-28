package mask

import (
	"strings"
	"testing"
)

// Tecleado con comillas desparejadas antes de la palabra clave: una cita que se traga «enable secret» no esconde el valor,
// un valor entre comillas que contiene una palabra clave sigue tapado entero.
func TestTecleadoConComillasDesparejadas(t *testing.T) {
	for _, cmd := range []string{`0" "0000 enable secret "Zq7f'`, `0" "0000 enable secret "Zq7f"`, `0" "enable secret "Zq7f'`, `"0000 enable secret "Zq7f'`,
		`x "y" z" username u password "Zq7g`, `0" "0000 enable secret "ab Zq7u"`, `0" "0000 snmp-server community "ab Zq7u" RO`, `ena pass 0 ab" Zq7c`} {
		c, _ := Command(cmd)
		cv, _ := CutCommandV("", cmd, c)
		if strings.Contains(c, "Zq7") || strings.Contains(cv, "Zq7") {
			t.Errorf("%q: Command=%q CutCommandV=%q", cmd, c, cv)
		}
	}
	for _, c := range []struct{ cmd, want string }{
		{`username u password "my secret Zq7pass"`, `username u password <MASKED:secret>`},
		{`enable secret Zq7h`, `enable secret <MASKED:secret>`},
		{`description "key secret notes"`, `description "key secret notes"`},
	} {
		if g, _ := Command(c.cmd); g != c.want {
			t.Errorf("%q = %q, quiero %q", c.cmd, g, c.want)
		}
	}
	// Eco partido: SecretStart ve también la lectura por espacios.
	for _, cmd := range []string{`0" "0000 enable secret 0 "ab Zq7v`, `0" "0000 username u password 0 "ab cd Zq7v`} {
		if i := SecretStart("", cmd); i < 0 || i > strings.Index(cmd, "Zq7") {
			t.Errorf("SecretStart(%q) = %d", cmd, i)
		}
	}
	// Cmd (archive log, CFGLOG, EEM): EEM con comillas escapadas y tipo 0 con comilla de cola.
	for _, l := range []string{`action 1.0 cli command "enable secret \"ab Zq7t\""`, `   12    34  bob  |key-str 0 ab" Zq7c`,
		`%PARSER-5-CFGLOG_LOGGEDCMD: User:bob logged command:key-str 0 ab" Zq7c`, ` action 1 cli command "ena pass 0 ab" Zq7c"`,
		` action 1 cli command "ip ospf message-digest-key 1 md5 0 "ab Zq7c"`} {
		if c := Cmd("ios", l); strings.Contains(c, "Zq7") {
			t.Errorf("Cmd(%q) = %q", l, c)
		}
	}
}

// Lo que hallaron las revisiones: un EEM con comillas escapadas en CFGLOG y en archive log (por Apply, Stream y Cmd) no
// destapa nada que antes se tapaba; la cita desparejada con NBSP entre las palabras también se tapa en CutCommandV y
// SecretStart; una cadena larga de modificadores tras la palabra clave sigue tapando y no se vuelve cuadrática.
func TestTecleadoComillasRevision(t *testing.T) {
	for _, l := range []string{
		`%PARSER-5-CFGLOG_LOGGEDCMD: User:bob logged command:action 2 cli command "enable secret \"ab Zq7t\""`,
		`   12    34  bob  |action 1.0 cli command "enable secret \"ab Zq7t\""`,
		`%PARSER-5-CFGLOG_LOGGEDCMD: User:bob logged command:action 2 cli command "snmp-server community \"ab Zq7t\" RO"`,
		`%PARSER-5-CFGLOG_LOGGEDCMD: User:bob logged command:action 2 cli command "username u secret \"ab cd Zq7t\""`,
		`%PARSER-5-CFGLOG_LOGGEDCMD: User:bob logged command:action 2 cli command "tacacs-server key \"ab Zq7t\""`,
	} {
		o, _ := Apply("ios", l+"\n")
		var st Stream
		s, _ := st.Line(l + "\n")
		for _, x := range []string{o, s, Cmd("ios", l)} {
			if strings.Contains(x, "Zq7") {
				t.Errorf("%q:\n%q", l, x)
			}
		}
	}
	for _, cmd := range []string{"0\" \"0000\u00a0enable\u00a0secret\u00a0\"Zq7f", "0\"\u00a0\"0000\u00a0enable\u00a0secret\u00a0\"Zq7f",
		"0\" \"0000\u00a0username\u00a0u\u00a0password\u00a0\"Zq7g"} {
		c, _ := Command(cmd)
		if cv, _ := CutCommandV("", cmd, cmd); strings.Contains(cv, "Zq7") { // sin la ayuda de Command: CutCommandV suma por sí
			t.Errorf("CutCommandV(%q, sin tapar) = %q", cmd, cv)
		}
		if cv, _ := CutCommandV("", cmd, c); strings.Contains(cv, "Zq7") {
			t.Errorf("CutCommandV(%q) = %q", cmd, cv)
		}
		if i := SecretStart("", cmd); i < 0 || i > strings.Index(cmd, "Zq7") {
			t.Errorf("SecretStart(%q) = %d", cmd, i)
		}
	}
	largo := `"` + strings.Repeat("password level ", 4000) + "1 Zq7z"
	if c, _ := Command(largo); strings.Contains(c, "Zq7") {
		t.Error("cadena larga de modificadores: valor visible")
	}
	// El tope de la lectura por espacios (32 modificadores; sin él, cada clave recorría hasta el fin: cuadrático): tras él se
	// tapa hasta el fin de la línea. Se prueba el comportamiento, no el reloj.
	l := `0" password ` + strings.Repeat("level x ", 40) + "Zq7z"
	if sp := wordSpans(l); len(sp) == 0 || sp[len(sp)-1][1] != len(l) || sp[len(sp)-1][0] >= strings.Index(l, "Zq7") { // empieza antes del valor: lo tapó el tope
		t.Errorf("lectura por espacios tras el tope: %v", sp)
	}
	if c, _ := Command("enable secret " + strings.Repeat("level 1 ", 20) + "Zq7z"); strings.Contains(c, "Zq7") {
		t.Errorf("más de 32 modificadores: valor visible: %q", c)
	}
}

// La lectura por espacios solo suma tramos a la de siempre: un «\» suelto como valor no revienta nada (la línea puede
// llegar por syslog UDP), y lo que la re-revisión halló destapado (EEM con «\"», «\\\"», tipográficas o NBSP antes del
// valor, en archive y CFGLOG) sigue tapado.
func TestTecleadoComillasSoloSuma(t *testing.T) {
	for _, l := range []string{`"x" key \`, `0" "0000 enable secret \`, `enable secret \ "x"`, `ERROR: "x" password \`, `\`, `"\`, `key "\`,
		`<189>12: *Nov 28 10:00:00: %PARSER-5-CFGLOG_LOGGEDCMD: User:x logged command:"x" key \`, "0\" \"0000\u00a0enable\u00a0secret\u00a0\\"} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%q: %v", l, r)
				}
			}()
			c, _ := Command(l)
			CutCommandV("", l, c)
			SecretStart("", l)
			Cmd("ios", l)
			Apply("ios", l+"\n")
			ApplyPlain("ios", l+"\n")
			var st Stream
			st.Typed(l)
		}()
	}
	for _, l := range []string{
		`   12    34  bob  |action 1.0 cli command "username u secret ab\" Zq7t\""`,
		`   12    34  bob  |action 1.0 cli command "enable secret \\\"ab Zq7t\\\""`,
		`   12    34  bob  |action 1.0 cli command "tacacs-server key \"ab \\"Zq7t\\" cd\""`,
		"%PARSER-5-CFGLOG_LOGGEDCMD: User:bob logged command:action 2 cli command \"enable secret 5\u00a0\\\"ab Zq7t\\\"\"",
		"   12    34  bob  |action 1.0 cli command \"username u password 7\u00a0\\\"ab Zq7t\\\"\"",
	} {
		if c := Cmd("ios", l); strings.Contains(c, "Zq7") {
			t.Errorf("Cmd(%q) = %q", l, c)
		}
	}
}
