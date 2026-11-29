package mask

import (
	"strings"
	"testing"
)

// Claves en URLs con espacios o caracteres raros: ninguna parte de la clave queda a la vista, en la config, en lo que
// se teclea (Command) y en el syslog que cita el comando.
func TestURLClaveRara(t *testing.T) {
	for _, c := range []struct{ in, clave string }{
		{"copy ftp://u:Zq7 pa55@10.1.1.1/x flash:", "Zq7 pa55"},
		{"copy ftp://u::Ab$Zq7c1sco= 9-@h flash:", ":Ab$Zq7c1sco= 9-"},
		{"copy scp://admin:Zq7 a b@10.1.1.1/cfg flash:", "Zq7 a b"},
		{"copy http://u:Zq7%40x y@h/f flash:", "Zq7%40x y"},
		{"copy FTP://u:Zq7Pa55@h/x flash:", "Zq7Pa55"},
		{"copy ftp://:Zq7Pa55@h/x flash:", "Zq7Pa55"},
		{`copy "ftp://u:Zq7 pa55@h/x" flash:`, "Zq7 pa55"},
		{" path scp://admin:Zq7 x@10.1.1.1/cfg", "Zq7 x"},
		{"ip ftp password 0 x ; copy ftp://u:Zq7 q@h/f flash:", "Zq7 q"},
		// la revisión: dos URLs, @ dentro de la clave, formas de host
		{"copy http://srv:8080/file scp://admin:Zq7 pa55@10.0.0.1/file", "Zq7 pa55"},
		{"copy ftp://h1:21/x scp://u:Zq7 q9@h2/y", "Zq7 q9"},
		{"copy ftp://u:Zq7@b c9@10.1.1.1/x flash:", "Zq7@b c9"},
		{"copy ftp://u:Zq7@x$y z@h/x flash:", "Zq7@x$y z"},
		{"copy ftp://u:Zq7 c1@[fe80::1%25eth0]/x flash:", "Zq7 c1"},
		{"copy http://u:Zq7 c2@h?x=1 flash:", "Zq7 c2"},
		{"copy http://u:Zq7 c3@h, flash:", "Zq7 c3"},
	} {
		for _, in := range []string{c.in, "%PARSER-5-CFGLOG_LOGGEDCMD: User:a  logged command:" + strings.TrimSpace(c.in)} {
			out, _ := Apply("ios-xe", in+"\n")
			for _, w := range strings.Fields(c.clave) {
				if len(w) >= 2 && strings.Contains(out, w) {
					t.Errorf("%q → %q deja ver %q", in, out, w)
				}
			}
		}
	}
}

// Una URL sin clave, con puerto o con @ fuera de las credenciales sigue igual.
func TestURLSinClaveIntacta(t *testing.T) {
	for _, in := range []string{"copy ftp://10.1.1.1/x flash:", "copy http://h:8080/f flash:", "ip http server", "url sftp://backup.example.com/repo",
		"copy tftp://10.1.1.1/a@b flash:", "show run | i http://h:80/x", "copy http://h:8080/f/a@b flash:", "copy http://u: ftp://x@h flash:",
		"Proxy: http://proxy.example.com:8080 configured by admin@corp.com", "%HTTP-6-X: GET http://10.0.0.1:80 from user@10.0.0.2",
		"http://[2001:db8::1]:8080 contact noc@example.com", // (el JSON en una línea sin espacios lo tapa urlPassword, igual que en main)
		"Proxy (http://proxy:8080), owner ops@corp.com", "server http://h:80, contact a@b.com", "copy ftp://u:@h/x flash:",
		" description backup scp://u:Cl4ve x@h/"} { // la descripción es texto libre, como en S1
		if out, _ := Apply("ios-xe", in+"\n"); strings.TrimSuffix(out, "\n") != in {
			t.Errorf("%q → %q", in, out)
		}
	}
}

// Lo que queda a la vista es exactamente lo que no es clave: el host, la ruta y lo que sigue.
func TestURLSalidaExacta(t *testing.T) {
	for in, want := range map[string]string{
		"copy ftp://u:Zq7 q@h/dir@x flash:":                            "copy ftp://u:<MASKED:secret>@h/dir@x flash:",
		"copy ftp://u:Zq7@b c9@10.1.1.1/x flash:":                      "copy ftp://u:<MASKED:secret>@10.1.1.1/x flash:",
		"copy http://srv:8080/file scp://admin:Zq7 pa55@10.0.0.1/file": "copy http://srv:8080/file scp://admin:<MASKED:secret>@10.0.0.1/file",
		"copy FTP://:Zq7Pa55@h/x flash:":                               "copy FTP://:<MASKED:secret>@h/x flash:",
		"copy 1ftp://u:Zq7 q@h/x flash:":                               "copy 1ftp://u:<MASKED:secret>@h/x flash:",
		"copy ftp://<MASKED:secret>x:Zq7 q@h/x flash:":                 "copy ftp://<MASKED:secret>x:<MASKED:secret>@h/x flash:",
		// el corte es uno solo desde lo primero que cambió: tapa de más el host y la ruta de la primera URL
		"copy ftp://u:pw@h1/x scp://v:Zq7 q@h2/y": "copy ftp://u:<MASKED:secret>@h2/y",
	} {
		if out, _ := Apply("ios-xe", in+"\n"); strings.TrimSuffix(out, "\n") != want {
			t.Errorf("%q → %q, quería %q", in, out, want)
		}
	}
}

// La clave de la URL va en el corte, no en S1: ApplyPlain (la v0.6.5, para syslogd) no cambia.
func TestURLNoTocaS1(t *testing.T) {
	in := "copy ftp://u:Zq7 q@h/x flash:"
	if out, _ := ApplyPlain("ios-xe", in+"\n"); out != in+"\n" {
		t.Errorf("ApplyPlain: %q", out)
	}
	var st Stream
	if out, _ := st.LineS1(in + "\n"); out != in+"\n" {
		t.Errorf("LineS1: %q", out)
	}
	// tampoco el corte de lo tecleado (la terminal decide con él): la clave la suma CutURL al grabar
	if out, vals := CutCommand("", in, in); out != in || len(vals) != 0 {
		t.Errorf("CutCommand: %q %v", out, vals)
	}
	if out := CutURL(in, in); out != "copy ftp://u:<MASKED:secret>@h/x flash:" {
		t.Errorf("CutURL: %q", out)
	}
	st = Stream{SinURL: true}
	if out, _ := st.Line(in + "\n"); out != in+"\n" {
		t.Errorf("Line con SinURL: %q", out)
	}
}
