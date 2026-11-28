package terminal

import (
	"strings"
	"testing"
)

// Se pega de una vez «crypto pki import … pem terminal» y la llave (la línea END sin Enter, como queda al pegar): el cuerpo
// de la llave no se graba ni en la salida ni en >>>, aunque la cabecera llegue como resto de un eco.
func TestLlavePegadaConCryptoPkiNoSeGraba(t *testing.T) {
	llave := "-----BEGIN RSA PRIVATE KEY-----\rMIIEpAIBAAKCAQEAZq7cuerpo1\rZq7cuerpo2+/AAAA\r-----END RSA PRIVATE KEY-----"
	for _, cab := range []string{"RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PRIVATE KEY"} {
		l := strings.ReplaceAll(llave, "RSA PRIVATE KEY", cab)
		eco := strings.ReplaceAll(l, "\r", "\r\n")
		cmd := "crypto pki import TP pem terminal password Zz9\r\n"
		for _, aviso := range []string{"", "% Enter PEM-formatted encrypted private key.\r\n", "% Enter PEM-formatted encrypted private key.\r\nEnd with a blank line or \"quit\" on a line by itself.\r\n"} {
			s := sesionTA([]paso{eq("\r\nR1(config)#"), tec("crypto pki import TP pem terminal password Zz9\r" + l), eq(cmd + aviso), eq(eco + "\r\n"),
				tec("\r\r"), eq("\r\n% PEM files import succeeded.\r\nR1(config)#")})
			if strings.Contains(s, "Zq7") {
				t.Errorf("%s / %q: el cuerpo de la llave quedó grabado:\n%s", cab, aviso, s)
			}
		}
	}
}
