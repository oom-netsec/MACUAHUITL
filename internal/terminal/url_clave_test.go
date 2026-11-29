package terminal

import (
	"strings"
	"testing"
	"time"
)

// La clave de una URL con espacios, tecleada en exec o en config: no se ve ni en el eco ni en >>>.
func TestURLClaveConEspacioEnLaTerminal(t *testing.T) {
	for _, pr := range []string{"R1#", "R1(config)#"} {
		for _, cmd := range []string{"copy ftp://u:Zq7 pa55@10.1.1.1/x flash:", "copy FTP://:Zq7pa55@h/x flash:", "do copy scp://u::Zq7c= 9-@h/x flash:"} {
			s := sesionTA([]paso{eq("\r\n" + pr), tec(cmd + "\r"), eq(cmd + "\r\nDestination filename [x]? "), tec("\r"), eq("\r\n%Error opening ftp://h/x (Timed out)\r\n" + pr)})
			if strings.Contains(s, "Zq7") || strings.Contains(s, "pa55") || strings.Contains(s, "9-@") {
				t.Errorf("%s %q:\n%s", pr, cmd, s)
			}
		}
	}
}

// En el grabador la clave de la URL se tapa solo en lo que se graba (Stream.SinURL): lo que decide (lastOut, la base de
// >>>) queda como antes, y >>> no la muestra.
func TestURLSoloAlGrabar(t *testing.T) {
	var b strings.Builder
	r := NewRecorder(&b, func() time.Time { return time.Unix(0, 0).UTC() })
	r.Output([]byte("\r\nR1#show logging\r\nAccessing ftp://u:Zq7 q@10.1.1.1/x...\r\n")) // una línea de salida (CutLine)
	if !strings.Contains(r.lastOut, "Zq7 q") || strings.Contains(r.lastSum, "Zq7") {
		t.Fatalf("lastOut %q lastSum %q", r.lastOut, r.lastSum)
	}
	r.Close()
	if out := b.String(); strings.Contains(out, "Zq7") {
		t.Errorf("%s", out)
	}
}
