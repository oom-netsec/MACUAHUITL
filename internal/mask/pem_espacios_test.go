package mask

import (
	"strings"
	"testing"
)

// El cuerpo de una llave privada pegada se tapa aunque la cabecera traiga espacios dobles o tabuladores, y en sus formas
// ENCRYPTED y OPENSSH.
func TestLlavePrivadaConEspaciosEnLaCabecera(t *testing.T) {
	cuerpo := "MIIEpAIBAAKCAQEAZq7cuerpo1\nZq7cuerpo2+/AAAA\n"
	for _, tipo := range []string{"RSA PRIVATE  KEY", "RSA PRIVATE\tKEY", "PRIVATE  KEY", "ENCRYPTED PRIVATE  KEY", "OPENSSH PRIVATE\tKEY", "EC PRIVATE KEY"} {
		for _, sep := range []string{" ", "\t", "  "} {
			in := "-----BEGIN" + sep + tipo + "-----\n" + cuerpo + "-----END" + sep + tipo + "-----\nhostname R1\n"
			for _, p := range fuzzPlatforms {
				o, _ := Apply(p, in)
				st, s := Stream{Platform: p}, ""
				for _, l := range strings.SplitAfter(in, "\n") {
					if y, ok := st.Line(l); ok {
						s += y
					}
				}
				for _, x := range []string{o, s} {
					if strings.Contains(x, "Zq7") || !strings.Contains(x, "hostname R1") {
						t.Errorf("%q %q (%s):\n%s", sep, tipo, p, x)
					}
				}
			}
		}
	}
}

// Una cabecera con un espacio Unicode (NBSP, U+3000, de ancho cero; al copiar de un correo o una página) también abre el
// bloque: el cuerpo se tapa entero, no solo la cabecera.
func TestLlavePrivadaConEspacioUnicodeEnLaCabecera(t *testing.T) {
	cuerpo := "MIIEpAIBAAKCAQEAZq7cuerpo1\nZq7cuerpo2+/AAAA\n"
	for _, sp := range []string{"\u00a0", "\u3000", "\u200b"} {
		for _, c := range []struct{ begin, end string }{
			{sp + "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"},
			{"-----BEGIN" + sp + "RSA PRIVATE KEY-----", "-----END" + sp + "RSA PRIVATE KEY-----"},
			{"-----BEGIN RSA PRIVATE" + sp + "KEY-----", "-----END RSA PRIVATE" + sp + "KEY-----"},
		} {
			in := c.begin + "\n" + cuerpo + c.end + "\nhostname R1\n"
			for _, p := range fuzzPlatforms {
				o, _ := Apply(p, in)
				st, s := Stream{Platform: p}, ""
				for _, l := range strings.SplitAfter(in, "\n") {
					if y, ok := st.Line(l); ok {
						s += y
					}
				}
				for _, x := range []string{o, s} {
					if strings.Contains(x, "Zq7") || !strings.Contains(x, "hostname R1") {
						t.Errorf("%q (%s):\n%s", c.begin, p, x)
					}
				}
			}
		}
	}
}
