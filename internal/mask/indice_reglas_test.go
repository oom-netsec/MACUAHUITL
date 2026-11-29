package mask

import (
	"math/rand"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"unicode"
)

// generar arma una cadena que puede cumplir la expresión: elige ramas al azar, cambia la caja de los literales con
// FoldCase, toma bytes ASCII de las clases y repite opcionales y repeticiones de 0 a 3 veces.
func generar(r *rand.Rand, re *syntax.Regexp, b *strings.Builder) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, c := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 && r.Intn(2) == 0 {
				if unicode.IsUpper(c) {
					c = unicode.ToLower(c)
				} else {
					c = unicode.ToUpper(c)
				}
			}
			b.WriteRune(c)
		}
	case syntax.OpCharClass:
		var asc []rune
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for c := re.Rune[i]; c <= re.Rune[i+1] && c < 0x80; c++ {
				asc = append(asc, c)
			}
		}
		if len(asc) > 0 {
			b.WriteRune(asc[r.Intn(len(asc))])
		}
	case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		b.WriteByte(byte(0x20 + r.Intn(0x5f)))
	case syntax.OpCapture:
		generar(r, re.Sub[0], b)
	case syntax.OpConcat:
		for _, s := range re.Sub {
			generar(r, s, b)
		}
	case syntax.OpAlternate:
		generar(r, re.Sub[r.Intn(len(re.Sub))], b)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		lo, hi := 0, 3
		switch re.Op {
		case syntax.OpPlus:
			lo = 1
		case syntax.OpQuest:
			hi = 1
		case syntax.OpRepeat:
			lo, hi = re.Min, re.Max
			if hi < 0 {
				hi = lo + 3
			}
		}
		for i, n := 0, lo+r.Intn(hi-lo+1); i < n; i++ {
			generar(r, re.Sub[0], b)
		}
	}
}

// Cada regla de iosRules: toda cadena ASCII que la cumple pasa el filtro por regla (sus palabras obligatorias). Recorre
// cada regla por sí sola, sin depender de que los casos de otras pruebas la cumplan: una regla nueva mal indexada falla aquí.
func TestFiltroPorReglaEsSolido(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i, re := range fuentesIndice() {
		rl := struct {
			re   *regexp.Regexp
			kind string
		}{re, "extra"}
		if i < len(iosRules) {
			rl.kind = iosRules[i].kind
		}
		p, err := syntax.Parse(rl.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		cumplen := 0
		for n := 0; n < 1500; n++ {
			var b strings.Builder
			generar(r, p, &b)
			s := b.String()
			if r.Intn(2) == 0 {
				s = "x " + s + " y"
			}
			if !rl.re.MatchString(s) {
				continue
			}
			cumplen++
			if set, ok := reglasPosibles(s); ok && !set.tiene(i) {
				t.Fatalf("regla %d (%s): %q la cumple y el filtro la deja afuera", i, rl.kind, s)
			}
		}
		if cumplen == 0 {
			t.Errorf("regla %d (%s): el generador no armó ninguna cadena que la cumpla: %s", i, rl.kind, rl.re)
		}
	}
}
