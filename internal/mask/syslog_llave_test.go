package mask

import (
	"strings"
	"testing"
)

// Un syslog asíncrono que cae dentro de una llave pegada (entre dos líneas del cuerpo o partiendo una) no la cierra: el
// resto del cuerpo sigue tapado y el syslog se graba.
func TestSyslogDentroDeLaLlaveNoLaCierra(t *testing.T) {
	syslog := "*Mar  1 00:00:01.123: %SYS-5-CONFIG_I: Configured from console by vty0"
	for _, in := range []string{
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAZq7cuerpo1\n" + syslog + "\nZq7cuerpo2+/AAAA\n-----END RSA PRIVATE KEY-----\nhostname R1\n",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n" + syslog + "\nZq7cuerpo1resto\nZq7cuerpo2+/AAAA\n-----END RSA PRIVATE KEY-----\nhostname R1\n",
		"-----BEGIN PRIVATE KEY-----\n" + syslog + "\nZq7cuerpo1\n-----END PRIVATE KEY-----\nhostname R1\n",
	} {
		for _, p := range fuzzPlatforms {
			o, _ := Apply(p, in)
			st, s := Stream{Platform: p}, ""
			for _, l := range strings.SplitAfter(in, "\n") {
				if y, ok := st.Line(l); ok {
					s += y
				}
			}
			for _, x := range []string{o, s} {
				if strings.Contains(x, "Zq7") || !strings.Contains(x, "hostname R1") || !strings.Contains(x, "%SYS-5-CONFIG_I") {
					t.Errorf("(%s):\n%s", p, x)
				}
			}
		}
	}
}
