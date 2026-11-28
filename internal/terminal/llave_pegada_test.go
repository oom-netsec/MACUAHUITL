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

// Un syslog (logging console o terminal monitor) que cae en medio del eco de la llave pegada no deja ver el resto del cuerpo.
func TestLlavePegadaConSyslogEnMedio(t *testing.T) {
	l := "-----BEGIN RSA PRIVATE KEY-----\rMIIEpAIBAAKCAQEAZq7cuerpo1\rZq7cuerpo2+/AAAA\r-----END RSA PRIVATE KEY-----"
	eco := strings.ReplaceAll(l, "\r", "\r\n") + "\r\n"
	syslog := "\r\n*Mar  1 00:00:01.123: %SYS-5-CONFIG_I: Configured from console by vty0\r\n"
	// Desde el cuerpo: un syslog que parte la cabecera misma («-----BEG», syslog, «IN RSA…») la deja sin reconocer; eso lo
	// cubre la red por forma, no este caso.
	for i := strings.Index(eco, "MIIE"); i < len(eco); i += 5 {
		s := sesionTA([]paso{eq("\r\nR1(config)#"), tec("crypto pki import TP pem terminal password Zz9\r" + l),
			eq("crypto pki import TP pem terminal password Zz9\r\n"), eq(eco[:i]), eq(syslog), eq(eco[i:]), tec("\r\r"), eq("\r\nR1(config)#")})
		if strings.Contains(s, "Zq7") {
			t.Errorf("syslog en %d: el cuerpo de la llave quedó grabado:\n%s", i, s)
		}
	}
}
