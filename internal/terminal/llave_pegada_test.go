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
	for _, fin := range []string{"", "  ", "\t", "\u00a0"} { // el texto copiado de un correo o un editor trae espacio al final
		syslogEnMedio(t, strings.ReplaceAll("-----BEGIN RSA PRIVATE KEY-----\rMIIEpAIBAAKCAQEAZq7cuerpo1\rZq7cuerpo2+/AAAA\r-----END RSA PRIVATE KEY-----", "\r", fin+"\r"))
	}
}

func syslogEnMedio(t *testing.T, l string) {
	eco := strings.ReplaceAll(l, "\r", "\r\n") + "\r\n"
	ios := "*Mar  1 00:00:01.123: %SYS-5-CONFIG_I: Configured from console by vty0"
	xr := "RP/0/RP0/CPU0:Nov 28 10:00:00.000 UTC: config[65000]: %MGBL-CONFIG-6-DB_COMMIT : Configuration committed by user 'u'"
	// Con su salto a cada lado, o pegado al cuerpo: sin salto después, sin salto antes o con solo «\r» antes.
	for _, syslog := range []string{"\r\n" + ios + "\r\n", "\r\n" + ios, ios + "\r\n", "\r" + ios + "\r\n", "\r\n" + xr + "\r\n", "\r" + xr} {
		// Desde el cuerpo: un syslog que parte la cabecera misma («-----BEG», syslog, «IN RSA…») la deja sin reconocer; eso lo
		// cubre la red por forma, no este caso.
		for i := strings.Index(eco, "MIIE"); i < len(eco); i += 5 {
			s := sesionTA([]paso{eq("\r\nR1(config)#"), tec("crypto pki import TP pem terminal password Zz9\r" + l),
				eq("crypto pki import TP pem terminal password Zz9\r\n"), eq(eco[:i]), eq(syslog), eq(eco[i:]), tec("\r\r"), eq("\r\nR1(config)#")})
			if strings.Contains(s, "Zq7") {
				t.Errorf("syslog %q en %d: el cuerpo de la llave quedó grabado:\n%s", syslog, i, s)
			}
		}
	}
}
