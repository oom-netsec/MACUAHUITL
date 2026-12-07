package mask_test

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oom-netsec/MACUAHUITL/internal/mask"
	"github.com/oom-netsec/MACUAHUITL/internal/terminal"
)

// El filtro por regla es solo optimización: con él y sin él, cada vía da exactamente lo mismo, byte a byte.
func TestIndiceIgualQueSinIndice(t *testing.T) {
	var ins []string
	plats := []string{"", "ios", "ios-xe", "nx-os", "asa", "ftd", "wlc-aireos", "ise"}
	cmds, _ := casosDif()
	ccmds, _ := canalCasos(canalTotal())
	envolturas := []string{"%s", "%%PARSER-5-CFGLOG_LOGGEDCMD: User:bob  logged command:%s", "ERROR: \"%s\"", "CMD: '%s' 10:00:00 UTC",
		"  7     3    bob@vty0   |  %s", "+%s", "R1(config)#%s", "do %s", "no %s", "\t %s", "\u00a0%s", "  %s  "}
	for _, c := range append(cmds, ccmds...) {
		for _, w := range envolturas {
			ins = append(ins, strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(w, "%%", "\x00"), "%s", c), "\x00", "%"))
		}
	}
	filepath.Walk("testdata", func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			if b, err := os.ReadFile(p); err == nil { // corpus de fuzz: «string("…")» por línea
				for _, l := range strings.Split(string(b), "\n") {
					if strings.HasPrefix(l, "string(") && strings.HasSuffix(l, ")") {
						if u, err := strconv.Unquote(l[7 : len(l)-1]); err == nil {
							ins = append(ins, strings.Split(u, "\n")...)
						}
					}
				}
			}
		}
		return nil
	})
	r := rand.New(rand.NewSource(3)) // mayúsculas al azar: el filtro mira la línea en minúsculas
	for i, n := 0, len(ins); i < n; i++ {
		b := []byte(ins[i])
		for j := range b {
			if r.Intn(3) == 0 && b[j] >= 'a' && b[j] <= 'z' {
				b[j] -= 32
			}
		}
		ins = append(ins, string(b))
		if i%5 == 0 { // (?i) pliega «ſ» a «s» y «K» (kelvin) a «k»: una línea así no puede pasar por el filtro en minúsculas
			ins = append(ins, strings.ReplaceAll(strings.ReplaceAll(ins[i], "s", "\u017f"), "k", "\u212a"))
		}
	}
	// Entero tarda unos 17 minutos: en la suite, una muestra fija de 1 de cada 32 (MASK_INDICE_COMPLETO=1 corre todo, sin
	// -race en corpus.yml). Con -race, 1 de cada 128 también con MACUAHUITL_CORPUS=full: compara dos caminos sin
	// concurrencia, y con 1 de 32 la corrida nocturna con -race pasaba de la hora.
	if os.Getenv("MASK_INDICE_COMPLETO") == "" {
		paso := 32
		if testing.Short() || raceBuild {
			paso = 128
		}
		var m []string
		for i := 0; i < len(ins); i += paso {
			m = append(m, ins[i])
		}
		ins = m
	}
	vias := map[string]func(p, in string) string{
		"Apply":      func(p, in string) string { o, _ := mask.Apply(p, in+"\n"); return o },
		"ApplyPlain": func(p, in string) string { o, _ := mask.ApplyPlain(p, in+"\n"); return o },
		"Typed": func(p, in string) string {
			var st mask.Stream
			return st.Typed(in)
		},
		"TypedLoose": func(p, in string) string {
			var st mask.Stream
			return st.TypedLoose(in)
		},
		"Prompted": func(p, in string) string {
			var st mask.Stream
			return st.Prompted(in, "")
		},
		"Cmd": func(p, in string) string { o, _ := mask.Command(in); return o },
		"CutText": func(p, in string) string {
			s1, _ := mask.ApplyPlain(p, in)
			return mask.CutText(p, in, s1)
		},
		"LineS1": func(p, in string) string {
			st := mask.Stream{Platform: p}
			o, ok := st.LineS1(in)
			return fmt.Sprint(o, ok)
		},
		"CutLine": func(p, in string) string {
			st := mask.Stream{Platform: p}
			s1, _ := st.LineS1(in)
			return st.CutLine(in, s1)
		},
		"CutCommand": func(p, in string) string {
			s1, _ := mask.Command(in)
			o, vs := mask.CutCommand("", in, s1)
			return fmt.Sprint(o, vs)
		},
	}
	porPlataforma := map[string]bool{"Apply": true, "ApplyPlain": true, "CutText": true, "LineS1": true, "CutLine": true}
	malos := 0
	for nom, f := range vias {
		for _, in := range ins {
			for _, p := range plats {
				mask.SinIndice(true)
				a := f(p, in)
				mask.SinIndice(false)
				if b := f(p, in); a != b {
					if malos++; malos <= 20 {
						t.Errorf("%s (%s) %q:\n  sin índice %q\n  con índice %q", nom, p, in, a, b)
					}
				}
				if !porPlataforma[nom] {
					break // Typed, Prompted, Cmd y CutCommand no dependen de la plataforma
				}
			}
		}
	}
	// Apply sobre bloques de 20 líneas: el estado del flujo (bloque, llaves) pasa de una a otra.
	for i := 0; i+20 <= len(ins); i += 20 {
		in := strings.Join(ins[i:i+20], "\n")
		for _, p := range []string{"", "ios-xe", "nx-os", "asa"} {
			mask.SinIndice(true)
			a, _ := mask.Apply(p, in)
			mask.SinIndice(false)
			if b, _ := mask.Apply(p, in); a != b {
				if malos++; malos <= 20 {
					t.Errorf("Apply en bloque (%s):\n  sin índice %q\n  con índice %q", p, a, b)
				}
			}
		}
	}
	// El grabador: lo tecleado con su eco, en exec y en config, y la salida que repite partes de lo tecleado (la memoria).
	r = rand.New(rand.NewSource(9))
	ses := 0
	for i := 0; i+4 <= len(ins); i += 4 {
		pr := []string{"R1#", "R1(config)#", "asa(config)# "}[r.Intn(3)]
		pasos := []string{"\r\n" + pr}
		for _, c := range ins[i : i+3] {
			if strings.ContainsAny(c, "\r\n") {
				continue
			}
			pasos = append(pasos, "T"+c+"\r", "O"+c+"\r\n"+pr)
			if f := strings.Fields(c); len(f) > 2 {
				pasos = append(pasos, "Oshow x\r\nfoo "+strings.Join(f[len(f)-2:], " ")+" bar\r\n"+ins[i+3]+"\r\n"+pr)
			}
		}
		sesion := func() string {
			var b strings.Builder
			rec := terminal.NewRecorder(&b, func() time.Time { return time.Unix(0, 0).UTC() })
			for _, p := range pasos {
				if p[0] == 'T' {
					rec.Input([]byte(p[1:]))
				} else {
					rec.Output([]byte(p[1:]))
				}
			}
			rec.Close()
			return b.String()
		}
		mask.SinIndice(true)
		a := sesion()
		mask.SinIndice(false)
		if b := sesion(); a != b {
			if malos++; malos <= 20 {
				t.Errorf("grabador:\n  sin índice %q\n  con índice %q", a, b)
			}
		}
		ses++
	}
	t.Logf("%d entradas, %d sesiones del grabador", len(ins), ses)
}
