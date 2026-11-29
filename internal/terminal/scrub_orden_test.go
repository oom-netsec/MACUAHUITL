package terminal

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
)

var vocab = []string{"alfa", "Bravo9", "char-lie", "Delta_1", "eco", "Fx7Kq2", "golf", "Hz3", "indigo", "Jv8Wq0r", "kilo",
	"Lm4", "<MASKED:enable-secret>", "<MASKED:z", "pw1-key1", "q>", "pw1-", "abab", "ab", "aba", "Pa55", "Xq-7z9!"}

// lineaAzar: una línea como la que deja la red de antes (con marcadores puestos) y valores de la memoria sacados de ella.
func lineaAzar(r *rand.Rand) (string, []string) {
	n := 2 + r.Intn(8)
	seps := []string{" ", " ", ", ", ":", "/", " ; ", "\t", "", "-"}
	var b strings.Builder
	var ws []string
	for i := 0; i < n; i++ {
		w := vocab[r.Intn(len(vocab))]
		if i > 0 {
			b.WriteString(seps[r.Intn(len(seps))])
		}
		b.WriteString(w)
		ws = append(ws, w)
	}
	l := b.String()
	var vals []string
	for i := 0; i < 1+r.Intn(5); i++ {
		switch r.Intn(4) {
		case 0:
			vals = append(vals, ws[r.Intn(len(ws))])
		case 1:
			a := r.Intn(len(l))
			vals = append(vals, l[a:a+1+r.Intn(len(l)-a)])
		case 2:
			if len(ws) > 1 {
				vals = append(vals, ws[0]+" "+ws[1])
			}
		default:
			vals = append(vals, vocab[r.Intn(len(vocab))])
		}
	}
	var limpio []string // sin texto de marcador: con él la red de antes tampoco era estable
	for _, v := range vals {
		if !strings.ContainsAny(v, "<>") {
			limpio = append(limpio, v)
		}
	}
	vals = limpio
	// lo que la red de antes ya tapó: algunos valores cambiados por un marcador
	for _, v := range vals {
		if r.Intn(2) == 0 && v != "" && !strings.ContainsAny(v, "<>") {
			l = strings.Replace(l, v, "<MASKED:secret>", 1)
		}
	}
	return l, vals
}

// La suma nunca toca un marcador que la línea ya traía: lo grabado tapa siempre todo lo de antes.
func TestMemoSumaNuncaTocaLoTapado(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for n := 0; n < 60000; n++ {
		l, vals := lineaAzar(r)
		frag := r.Intn(2) == 0
		tp := memoTapa(l, frag, vals)
		for _, o := range tp.orig {
			for k := o[0]; k < o[1]; k++ {
				if tp.m[k] {
					t.Fatalf("tocó un marcador: %q %q", l, vals)
				}
			}
		}
	}
}

// El orden de la memoria no cambia lo grabado.
func TestMemoSumaOrdenNoImporta(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	for n := 0; n < 60000; n++ {
		l, vals := lineaAzar(r)
		if len(vals) < 2 {
			continue
		}
		frag := r.Intn(2) == 0
		a := memoSuma(l, "", frag, vals)
		rv := append([]string(nil), vals...)
		r.Shuffle(len(rv), func(i, j int) { rv[i], rv[j] = rv[j], rv[i] })
		if b := memoSuma(l, "", frag, rv); a != b {
			t.Fatalf("%q %q frag=%v\n%q\n%q", l, vals, frag, a, b)
		}
	}
}

// Los casos de las revisiones.
func TestMemoSumaCasos(t *testing.T) {
	for _, c := range []struct {
		l, sale string
		frag    bool
		vals    []string
	}{
		{"foo <MASKED:secret> q9z bar", "foo <MASKED:secret> bar", false, []string{"Zq7X2IR2", "Zq7X2IR2 q9z"}},
		{"x <MASKED:secret> mid <MASKED:secret> y", "x <MASKED:secret> y", false, []string{"Aa11 mid Bb22"}},
		{"x pw1-<MASKED:secret>", "x <MASKED:secret>", false, []string{"pw1-", "key1"}},
		{"Reply: <MASKED:secret>-7z9!", "Reply: <MASKED:secret>", false, []string{"Pa55", "Pa55 Xq", "Xq-7z9!"}},
		{"show run | i Zq9", "show run | i Zq9", false, []string{"Zq9"}},                                                                                      // corto: ni palabra entera ni trozo sin marcador
		{"<MASKED:a>-,-<MASKED:b>", "<MASKED:a><MASKED:secret><MASKED:b>", false, []string{"-,-"}},                                                            // el hueco justo del largo del valor
		{"<MASKED:a>,<MASKED:b>", "<MASKED:a>,<MASKED:b>", false, []string{"x,y"}},                                                                            // una coma entre dos campos
		{"enable secret <MASKED:enable-secret> <MASKED:secret>", "enable secret <MASKED:enable-secret> <MASKED:secret>", false, []string{"My Secret phrase"}}, // espacio entre campos
		{"x Aa11 Bb22 y", "x <MASKED:secret> y", false, []string{"Aa11", "Bb22", "a11 B"}},                                                                    // el espacio, con lo recién tapado
		{"56 end", "<MASKED:secret> end", true, []string{"Ab12Cd34Ef56"}},                                                                                     // frag: la cola más corta (2 bytes)
		{"x Ab", "x <MASKED:secret>", true, []string{"Ab12Cd34Ef56"}},                                                                                         // frag: la cabeza más corta
		{"<MASKED:p> upx", "<MASKED:p> upx", false, []string{"Pa55 up"}},                                                                                      // la cola termina en límite de palabra
		{"9zq end", "<MASKED:secret>end", true, []string{"Zq7X2IR2 q9zq "}},                                                                                   // frag: la cola de un eco partido al inicio
		{"x Ab12Cd34Ef", "x <MASKED:secret>", true, []string{"Ab12Cd34Ef56"}},                                                                                 // frag: la cabeza al final
		{"<MASKED:p> up", "<MASKED:p> up", false, []string{"Pa55 up go"}},                                                                                     // el fin de línea no es un bloque
		{"Changed <MASKED:secret> to x", "Changed <MASKED:secret> to x", false, []string{"go to work"}},
		{"x abc1 <MASKED:secret> y", "x <MASKED:secret> y", false, []string{"Zq7X2IR2", "abc1 Zq7X2IR2"}},      // cabeza antes
		{"xabababab", "xabab<MASKED:secret>", false, []string{"abab"}},                                         // pegada, como la de antes
		{"x <MASKED:secret> mid Bb22 y", "x <MASKED:secret> y", false, []string{"Bb22", "Aa11 mid Bb22 tail"}}, // trozo hasta lo nuevo
	} {
		if o := memoSuma(c.l, "", c.frag, c.vals); o != c.sale {
			t.Errorf("%q %v: %q, quería %q", c.l, c.vals, o, c.sale)
		}
	}
}

// En el grabador: un secreto corto recordado antes que la frase que lo contiene ya no deja la cola de la frase a la
// vista cuando la salida la repite (en main salía «<MASKED:secret> q9z»).
func TestGrabadorFraseTrasValorRepetido(t *testing.T) {
	for _, cmds := range [][]string{
		{"enable secret 0 Zq7X2IR2", "enable secret 0 Zq7X2IR2 q9z"},
		{"username bob password 0 Zq7X2IR2", "username ann password 0 Zq7X2IR2 q9z"},
		{"key-string Zq7X2IR2", "key-string Zq7X2IR2 q9z"},
	} {
		r, b := newRec()
		r.Output([]byte("SW1(config)#"))
		for _, c := range cmds {
			r.Input([]byte(c + "\r"))
			r.Output([]byte(c + "\r\nSW1(config)#"))
		}
		r.Output([]byte("do show x\r\nfoo Zq7X2IR2 q9z bar\r\nSW1(config)#"))
		r.Close()
		if out := b.String(); strings.Contains(out, "q9z") || strings.Contains(out, "Zq7X2IR2") {
			t.Errorf("%v:\n%s", cmds, out)
		}
	}
}

// La revisión: lo que M₁ tapa de más no puede romperle el tapado a M₂ (la base es la de siempre y la suma va al final).
func TestGrabadorM1NoRompeM2(t *testing.T) {
	r, b := newRec()
	r.Output([]byte("SW1#\r\n")) // un prompt sin pendientes vacía la memoria: se carga después
	r.secrets, r.secrets2, r.win, r.win2 = []string{"Pa55", "Pa55 Xq"}, []string{"Xq-7z9!"}, 5, 5
	r.Output([]byte("Reply: Pa55 Xq-7z9!\r\n"))
	r.Close()
	if out := b.String(); strings.Contains(out, "7z9") || strings.Contains(out, "Pa55") {
		t.Errorf("%s", out)
	}
}

// Costo con la memoria llena (16 + 64 valores) sobre una línea del tope, y sobre una línea hostil.
func BenchmarkMemoSuma(b *testing.B) {
	var vals []string
	for i := 0; i < 80; i++ {
		vals = append(vals, "Wv7p"+strings.Repeat("y", i))
	}
	for _, c := range []struct{ nom, l string }{
		{"normal", strings.Repeat("interface Gi0/1 description <MASKED:secret> uplink ", 64*1024/50)},
		{"hostil", strings.Repeat("a", 64*1024)},
	} {
		vs := vals
		if c.nom == "hostil" {
			vs = []string{strings.Repeat("a", 32*1024), "a a", strings.Repeat("a", 500)}
		}
		b.Run(c.nom, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				memoSuma(c.l, "", true, vs)
			}
		})
	}
}

// La suma no toca el prompt: la red de antes nunca lo vio («asa/admin#» con el secreto «admin»).
func TestMemoSumaNoTocaElPrompt(t *testing.T) {
	// un prompt que cortaría un marcador no se respeta: el marcador queda entero
	if o := memoSuma("<MASKED:secret> admin", "<MASKED:se", false, []string{"admin"}); o != "<MASKED:secret> <MASKED:secret>" {
		t.Errorf("%q", o)
	}
	// la línea reemplazada entera (el resto de un secreto) no trae el prompt: el marcador queda entero
	if o := memoSuma("<MASKED:secret>", "R1#", false, []string{"secret"}); o != "<MASKED:secret>" {
		t.Errorf("%q", o)
	}
	if o := memoSuma("asa/admin# show resource usage", "asa/admin#", false, []string{"admin"}); o != "asa/admin# show resource usage" {
		t.Errorf("%q", o)
	}
	if o := memoSuma("asa/admin# x admin", "asa/admin#", false, []string{"admin"}); o != "asa/admin# x <MASKED:secret>" {
		t.Errorf("%q", o)
	}
}

// Alfabeto chico (la revisión): bloques que crecen no pueden cambiar lo grabado según el orden.
func TestMemoSumaOrdenAlfabetoChico(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	al := []string{"a", "b", "ab", " ", "-", "x1", "<MASKED:secret>", "<MASKED:k>"}
	for n := 0; n < 200000; n++ {
		var b strings.Builder
		for i := 0; i < 2+r.Intn(10); i++ {
			b.WriteString(al[r.Intn(len(al))])
		}
		l := b.String()
		var vals []string
		for i := 0; i < 2+r.Intn(3); i++ {
			var w strings.Builder
			for j := 0; j < 1+r.Intn(5); j++ {
				w.WriteString(al[r.Intn(6)])
			}
			vals = append(vals, w.String())
		}
		frag := r.Intn(2) == 0
		a := memoSuma(l, "", frag, vals)
		rv := append([]string(nil), vals...)
		r.Shuffle(len(rv), func(i, j int) { rv[i], rv[j] = rv[j], rv[i] })
		if o := memoSuma(l, "", frag, rv); o != a {
			t.Fatalf("%q frag=%v\n%q → %q\n%q → %q", l, frag, vals, a, rv, o)
		}
	}
}

// El eco: lo que la suma tapa en la línea grabada tampoco sale en >>>.
func TestGrabadorEcoConSuma(t *testing.T) {
	r, b := newRec()
	r.Output([]byte("R1(config)#\r\n"))
	r.secrets, r.win = []string{"Zq7X2IR2", "Zq7X2IR2 q9z"}, 5
	r.Input([]byte("description Zq7X2IR2 q9z\r"))
	r.Output([]byte("R1(config)#description Zq7X2IR2 q9z\r\nR1(config)#"))
	r.Close()
	if out := b.String(); strings.Contains(out, "q9z") || strings.Contains(out, "Zq7X2IR2") || !strings.Contains(out, "R1(config)#description <MASKED:") {
		t.Errorf("%s", out)
	}
}

// Costo: la línea hostil de la revisión (marcadores con «ab» entre ellos y valores largos que lo contienen).
func TestMemoSumaCostoAcotado(t *testing.T) {
	var vals []string
	for i := 0; i < 64; i++ {
		vals = append(vals, strings.Repeat("x", i)+strings.Repeat("ab", 500))
	}
	l := strings.Repeat("<MASKED:p>ab", 64*1024/12)
	tp := memoTapa(l, false, vals)
	if tp.pres < -memoPresupuesto { // el presupuesto se pasa a lo sumo por la última comparación
		t.Fatalf("presupuesto: %d", tp.pres)
	}
}

// El eco: la suma no toca el prompt aunque traiga un valor recordado (la red de antes nunca lo vio).
func TestGrabadorEcoNoTocaElPrompt(t *testing.T) {
	r, b := newRec()
	r.Output([]byte("Ab12Cd(config)#\r\n"))
	r.secrets, r.win = []string{"Ab12Cd", "Zq7X2IR2"}, 5
	r.Input([]byte("description Zq7X2IR2\r"))
	r.Output([]byte("Ab12Cd(config)#description Zq7X2IR2\r\nAb12Cd(config)#"))
	r.Close()
	if out := b.String(); !strings.Contains(out, "Ab12Cd(config)#description <MASKED:") || strings.Contains(out, "Zq7X2IR2") {
		t.Errorf("%s", out)
	}
}

// Una cadena más larga que cualquier tope de vueltas, con la memoria en el orden que menos ayuda.
func TestMemoSumaCadenaLarga(t *testing.T) {
	l := "<MASKED:secret>"
	var vals []string
	for i := 1; i <= 40; i++ {
		l += fmt.Sprintf(" a%d", i)
		vals = append(vals, fmt.Sprintf("Z a%d", i))
	}
	a := memoSuma(l, "", false, vals)
	slices.Reverse(vals)
	if b := memoSuma(l, "", false, vals); a != b || a != "<MASKED:secret>" {
		t.Errorf("%q\n%q", a, b)
	}
}

// >>> no muestra una palabra que la línea de siempre tapaba aunque la suma deje un marcador pegado a ella.
func TestVisibleOnlyConLasDosLineas(t *testing.T) {
	out := "R1#ping <MASKED:secret>x-q9z"
	sum := memoSuma(out, "R1#", false, []string{"Pa55 x-"})
	if got := visibleOnly(visibleOnly("ping q9z", out), sum); strings.Contains(got, "q9z") {
		t.Errorf("%q (suma %q)", got, sum)
	}
}

// matchEcho: >>> no muestra lo que tapó la línea de siempre aunque la línea grabada (con la suma) deje un marcador pegado
// a la palabra.
func TestMatchEchoConLasDosLineas(t *testing.T) {
	r, b := newRec()
	r.eco = []ecoPend{{text: "ping q9z", out: "ping q9z"}}
	r.matchEcho("R1#ping q9z", "R1#ping <MASKED:secret>x-q9z", "R1#ping <MASKED:secret>q9z")
	r.Close()
	if out := b.String(); strings.Contains(out, "q9z") || !strings.Contains(out, ">>> ping <MASKED:") {
		t.Errorf("%s", out)
	}
}

// El eco partido por un mensaje del equipo: >>> junta lo que vio cada trozo con las dos máscaras.
func TestMatchEchoPartidoConLasDosLineas(t *testing.T) {
	r, b := newRec()
	r.eco = []ecoPend{{text: "ping q9z", out: "ping q9z", got: "ping", seen: "R1#ping", seen2: "R1#ping"}}
	r.matchEcho("q9z", "<MASKED:secret>x-q9z", "<MASKED:secret>q9z")
	r.Close()
	if out := b.String(); strings.Contains(out, "q9z") || !strings.Contains(out, ">>> ping <MASKED:") {
		t.Errorf("%s", out)
	}
}

// Close con lo tecleado sin Enter: >>> no muestra lo que tapó ninguna de las dos líneas.
func TestCloseConLasDosLineas(t *testing.T) {
	r, b := newRec()
	r.line, r.tail = []byte("ping q9z"), []byte("R1#ping q9z")
	r.lastOut, r.lastSum = "R1#ping <MASKED:secret>x-q9z", "R1#ping <MASKED:secret>q9z"
	r.Close()
	if out := b.String(); strings.Contains(out, "q9z") || !strings.Contains(out, ">>> ping <MASKED:") {
		t.Errorf("%s", out)
	}
}

// Un prompt pegado a un marcador se respeta (no lo corta).
func TestMemoSumaPromptPegadoAMarcador(t *testing.T) {
	if o := memoSuma("Ab12Cd#<MASKED:x>", "Ab12Cd#", false, []string{"Ab12Cd"}); o != "Ab12Cd#<MASKED:x>" {
		t.Errorf("%q", o)
	}
}

// El presupuesto alcanza para una línea larga común: un valor que se repite miles de veces se tapa en todas, y el orden
// no cambia lo que sigue.
func TestMemoSumaLineaLargaComun(t *testing.T) {
	l := strings.Repeat("cisco ", 64*1024/6)
	if o := memoSuma(l, "", false, []string{"cisco"}); strings.Contains(o, "cisco") {
		t.Fatalf("quedó a la vista: %d", strings.Count(o, "cisco"))
	}
	l = strings.Repeat("cisco ", 2000) + "<MASKED:secret> q9z"
	a := memoSuma(l, "", false, []string{"cisco", "Zq7X2IR2 q9z"})
	if b := memoSuma(l, "", false, []string{"Zq7X2IR2 q9z", "cisco"}); a != b || strings.Contains(a, "q9z") {
		t.Errorf("el orden importa o queda q9z: %q", a[len(a)-40:])
	}
}
