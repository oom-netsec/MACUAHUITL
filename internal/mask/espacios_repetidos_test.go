package mask

import (
	"strings"
	"testing"
)

// fugaEspacios corre l por Apply y por Stream.Line (línea a línea) en cada plataforma del fuzz y devuelve la primera salida
// con marca.
func fugaEspacios(l, marca string) (plat, out string) {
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

// Varios espacios, tabuladores, \v, \f, \r o espacios de ancho cero entre la palabra clave y el valor: las reglas piden un
// espacio, pero el valor se tapa igual (un log o un texto pegado no siempre trae uno solo).
func TestEspaciosRepetidosTrasLaClave(t *testing.T) {
	for _, l := range []string{"enable secret  Zq7a", "enable secret  \"Zq7a", "enable secret\t0\tZq7a", "username u password\t0\tZq7a", "username u password  0  Zq7a",
		"username u password\u200b 0\u200b \"Zq7a", "line vty 0 4\n password  Zq7a", "snmp-server community  Zq7a RO", "tacacs-server key\t\tZq7a",
		"enable secret\vZq7a", "enable secret \fZq7a", "enable secret\rZq7a", "enable secret \rZq7a",
		// Dos espacios tras el tipo: la cadena sobre el original tapa el dígito y la copia el valor, con el mismo número de marcas.
		"enable secret 5  $1$Zq7a", "username u password 0  Zq7a", " ip ospf message-digest-key 1 md5 7  Zq7a", "tacacs-server key 7  Zq7a",
		" authentication key eigrp 100 0  Zq7a key-id 1", "snmp-server user U G v3 auth sha-2 256  Zq7a priv aes 256 Zq7b",
		// La cadena desescapa «\"»: lo visible se compara también desescapado.
		`username u password  0  ab\"Zq7a`,
		// Una regla de dentro de la palabra (url, JSON, XML) tapa solo un pedazo en el original: lo que queda a la vista cuenta.
		"enable secret  ftp://u:pw@h/Zq7a", " key-string \thttp://u:p@Zq7a", "snmp-server\vcommunity http://u:p@Zq7b", `enable ` + "\t" + `secret "key":"u:p@"Zq7a`,
		"no username u password 0 \f<key>u:p@</key>Zq7a"} {
		if p, out := fugaEspacios(l, "Zq7"); p != "" || out != "" {
			t.Errorf("%q (%s): %q", l, p, out)
		}
	}
	// Una línea que ya se tapaba igual con un espacio no se tapa de más ni se cuenta dos veces por traer dos espacios.
	in := "%PARSER-5-CFGLOG_LOGGEDCMD: User:a  logged command:copy tftp://u:Cl4ve@10.1.1.1/x flash:"
	if out, n := Apply("ios-xe", in+"\n"); !strings.Contains(out, "tftp://u:<MASKED:url-password>@10.1.1.1/x") || n["secret"] != 0 {
		t.Errorf("CFGLOG: %q %v", out, n)
	}
	// Sin tapado nuevo no se anota «secret: 0».
	if _, n := Apply("nx-os", "username admin password 5 $5$abc  role network-admin\n"); n["secret"] != 0 {
		t.Errorf("conteo: %v", n)
	} else if _, ok := n["secret"]; ok {
		t.Errorf("secret:0 en los conteos: %v", n)
	}
}
