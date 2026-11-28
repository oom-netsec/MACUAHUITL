package terminal

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// fuzzOps arma una secuencia de operaciones: [op][n][n bytes]… (op%4: 0 Input, 1 Output, 2 línea de syslog con marca, 3 pegado de una llave con crypto pki).
func fuzzOps(parts ...string) []byte {
	var b []byte
	for i, p := range parts {
		b = append(b, byte((i+1)%2), byte(len(p)))
		b = append(b, p...)
	}
	return b
}

// FuzzRecorder: Input y Output intercalados. Nunca pánico ni cuelgue, cada línea de syslog que el equipo emite aparece
// exactamente una vez en la grabación, y el cuerpo de una llave privada pegada con «crypto pki import … pem terminal»
// nunca se graba.
func FuzzRecorder(f *testing.F) {
	f.Add(fuzzOps("ciscoasa# ", "failover key Secret1\r", "failover key Secret1\r\n", "show clock\r", "show clock\r\n10:00\r\nciscoasa# "))
	f.Add(fuzzOps("SW1#", "enable\r", "Password: ", "hola\r", "SW1#"))
	f.Add(fuzzOps("-----BEGIN RSA PRIVATE KEY-----\r\nabc\r\n", "username u password 0 x\r"))
	f.Add(append(fuzzOps("SW1#", "show x\r"), 2, 0, 1, 3, 'a', '\n', 'b', 2, 0))
	f.Add([]byte{3, 0})
	f.Add(append(fuzzOps("SW1#", "conf t\r", "conf t\r\nR1(config)#"), 3, 0))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		done := make(chan string, 1)
		go func() {
			var sb strings.Builder
			r := NewRecorder(&sb, func() time.Time { return time.Date(2026, 11, 6, 10, 0, 0, 0, time.UTC) })
			marks := 0
			for len(data) >= 2 {
				op, n := data[0]%4, int(data[1])
				data = data[2:]
				if n > len(data) {
					n = len(data)
				}
				p := data[:n]
				data = data[n:]
				switch op {
				case 0:
					r.Input(p)
				case 1:
					r.Output(p)
				case 2:
					r.Output([]byte(fmt.Sprintf("\r\n%%ASA-5-111008: LOGMARK-%d-ZQX\r\n", marks)))
					marks++
				default:
					// Se pega «crypto pki import … pem terminal» con una llave (la END sin Enter) y el equipo la devuelve tras el eco.
					llave := "-----BEGIN RSA PRIVATE KEY-----\rMIIEZQKEYCUERPO1\rZQKEYCUERPO2+/A\r-----END RSA PRIVATE KEY-----"
					// El eco se parte en un punto que elige el fuzz y ahí cae un syslog (a veces a media línea del cuerpo).
					r.Input([]byte("crypto pki import TP pem terminal password Zz9\r" + llave))
					eco := "\r\nR1(config)#crypto pki import TP pem terminal password Zz9\r\n" + strings.ReplaceAll(llave, "\r", "\r\n") + "\r\n"
					cuerpo := strings.Index(eco, "MIIE") // desde el cuerpo: partir la cabecera misma lo cubre la red por forma
					k := cuerpo + n%(len(eco)-cuerpo)
					// El primer byte elige el syslog (IOS o IOS-XR) y si llega con su salto a cada lado o pegado al cuerpo.
					sl, fr := "*Mar  1 00:00:01.123: %SYS-5-CONFIG_I: Configured from console by vty0", "\r\n%s\r\n"
					if len(p) > 0 {
						if p[0]&4 != 0 {
							sl = "RP/0/RP0/CPU0:Nov 28 10:00:00.000 UTC: config[65000]: %MGBL-CONFIG-6-DB_COMMIT : Configuration committed"
						}
						fr = []string{"\r\n%s\r\n", "\r\n%s", "%s\r\n", "\r%s\r\n"}[p[0]%4]
					}
					r.Output([]byte(eco[:k] + fmt.Sprintf(fr, sl) + eco[k:]))
					r.Input([]byte("\r\r"))
					r.Output([]byte("\r\nR1(config)#"))
				}
			}
			r.Close()
			out := sb.String()
			if strings.Contains(out, "ZQKEY") {
				done <- "el cuerpo de una llave pegada quedó grabado:\n" + out
				return
			}
			for i := 0; i < marks; i++ {
				if c := strings.Count(out, fmt.Sprintf("LOGMARK-%d-ZQX\n", i)); c != 1 {
					done <- fmt.Sprintf("LOGMARK-%d aparece %d veces en:\n%s", i, c, out)
					return
				}
			}
			done <- ""
		}()
		select {
		case msg := <-done:
			if msg != "" {
				t.Fatal(msg)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("el Recorder se colgó")
		}
	})
}
