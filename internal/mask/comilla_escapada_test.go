package mask

import (
	"strings"
	"testing"
)

// fugaPorApplyYLine corre l por Apply y por Stream.Line (línea a línea) en cada plataforma del fuzz y devuelve la primera
// salida con marca.
func fugaPorApplyYLine(l, marca string) (plat, out string) {
	for _, p := range fuzzPlatforms {
		o, _ := Apply(p, l+"\n")
		st, s := Stream{Platform: p}, ""
		for _, x := range strings.SplitAfter(l+"\n", "\n") {
			if y, ok := st.Line(x); ok {
				s += y
			}
		}
		for _, x := range []string{o, s} {
			if strings.Contains(x, marca) {
				return p, x
			}
		}
	}
	return "", ""
}

// Una comilla escapada («\"») dentro de un valor entre comillas no lo cierra; si así la cadena no cierra, la comilla de
// antes sí lo hacía (una clave que acaba en «\»); y con tipo 0 el valor sigue tapado hasta el fin de la línea.
func TestComillaEscapadaDentroDeLaCita(t *testing.T) {
	for _, l := range []string{
		`username u password "ab\" Zq7cola"`, `username u password 0 "ab\" Zq7c"`, `tacacs-server key "Zq1\" Zq7b\".Zq7c" x`,
		`snmp-server user u g v3 auth md5 Zq7d priv aes 128 "x\" Zq7e"`, `enable secret "a\" Zq7f"`,
		`enable secret "ab Zq7c\"`, `username u password "my Zq7c\"`, `tacacs-server key 7 "ab Zq7c\"`,
		`tacacs-server host 1.1.1.1 key 7 "ab Zq7c\" timeout 5`, `snmp-server community "ab Zq7c\" RO`, `enable secret "ab Zq7c\\\"`,
		`username u password 0 "ab\"cd" Zq7s`, `enable secret 0 "x\"y" Zq7s`, `tacacs-server key 0 "a\"b" Zq7s`, "line vty 0 4\n password 0 \"a\\\"b\" Zq7s",
		// Si las dos lecturas no acaban igual, no se sabe dónde acaba el valor: se tapa hasta el fin de la línea (no se traga
		// una palabra de secreto que viene después y deja ver lo que sigue a la comilla).
		`enable secret "x\" key 0 ab" Zq7w`, `snmp-server community "x\" key 0 ab" Zq7w`, `foo key 7 "x\" password 0 ab" Zq7w`, `enable secret "x\" key 0 ab"Zq0w Zq7w`,
	} {
		if p, out := fugaPorApplyYLine(l, "Zq7"); p != "" || out != "" {
			t.Errorf("%q (%s): %q", l, p, out)
		}
	}
}
