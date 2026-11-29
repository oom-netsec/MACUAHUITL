package mask

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
	"unicode"
)

// Filtro previo de la copia por espacios repetidos en LineS1 (la salida impresa, donde las tablas de columnas alineadas
// son la mayor parte del volumen): una línea ASCII solo paga la 2.ª pasada de reglas si podría cumplir alguna. Las pistas
// salen de las propias expresiones de la cadena (reglas y encabezados de log), no de una lista a mano: una palabra
// obligatoria de cada una, y las que no tienen ninguna se prueban sobre la línea.
var (
	hintOnce sync.Once
	hintPfx  map[string][]string // palabras de pista por sus 3 primeros bytes
	hintRes  []*regexp.Regexp    // expresiones sin palabra obligatoria
)

// hintSources: las expresiones con las que line1 decide tapar.
func hintSources() []*regexp.Regexp {
	src := []*regexp.Regexp{genericHead, negada, loggedCmd, archiveLog, cliHistory, histCmd, acctCmd}
	src = append(src, cmdSyslog...)
	for _, r := range iosRules {
		src = append(src, r.re)
	}
	return src
}

func loadHints() {
	hintPfx = map[string][]string{}
	add := func(w string) {
		k := w[:3]
		for _, x := range hintPfx[k] {
			if x == w {
				return
			}
		}
		hintPfx[k] = append(hintPfx[k], w)
	}
	for _, re := range hintSources() {
		ws := requiredWords(re.String())
		if len(ws) == 0 {
			hintRes = append(hintRes, re)
		}
		for _, w := range ws {
			add(w)
		}
	}
}

// secretHint: la línea trae una palabra obligatoria de alguna expresión de la cadena, o cumple una que no tiene ninguna.
func secretHint(line string) bool {
	hintOnce.Do(loadHints)
	l := strings.ToLower(line)
	for i := 0; i+3 <= len(l); i++ {
		for _, w := range hintPfx[l[i:i+3]] {
			if strings.HasPrefix(l[i:], w) {
				return true
			}
		}
	}
	for _, re := range hintRes {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

// requiredWords: palabras (3 o más letras, dígitos o guiones, en minúsculas) tales que toda cadena que cumple expr trae al
// menos una; nil si no se puede asegurar.
func requiredWords(expr string) []string {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	return reqWords(re.Simplify())
}

func reqWords(r *syntax.Regexp) []string {
	switch r.Op {
	case syntax.OpLiteral:
		var out []string
		for _, w := range strings.FieldsFunc(strings.ToLower(string(r.Rune)), func(c rune) bool {
			return !(unicode.IsLetter(c) || unicode.IsDigit(c) || c == '-')
		}) {
			if len(w) >= 3 {
				out = append(out, w)
			}
		}
		return out
	case syntax.OpCapture, syntax.OpPlus:
		return reqWords(r.Sub[0])
	case syntax.OpRepeat:
		if r.Min > 0 {
			return reqWords(r.Sub[0])
		}
	case syntax.OpConcat: // toda coincidencia trae lo de cada parte: basta lo de una, la más específica (palabras más largas)
		var best []string
		for _, s := range r.Sub {
			if w := reqWords(s); len(w) > 0 && (best == nil || shortest(w) > shortest(best)) {
				best = w
			}
		}
		return best
	case syntax.OpAlternate: // trae lo de alguna rama: hace falta algo en todas
		var out []string
		for _, s := range r.Sub {
			w := reqWords(s)
			if len(w) == 0 {
				return nil
			}
			out = append(out, w...)
		}
		return out
	}
	return nil
}

func shortest(ws []string) int {
	n := len(ws[0])
	for _, w := range ws[1:] {
		n = min(n, len(w))
	}
	return n
}

// Filtro por regla de iosRules: una línea ASCII solo corre la expresión de una regla si trae alguna de sus palabras
// obligatorias (requiredWords: toda línea que la cumple trae al menos una, en cualquier caja). Las palabras salen de las
// expresiones, no de una lista a mano. Una línea con bytes no ASCII corre todas: (?i) también pliega «ſ» y «K».
// La línea se recorre una vez: cada palabra se busca por sus 3 primeros bytes y marca las reglas que la exigen.
type reglaSet [(maxReglas + 63) / 64]uint64

const maxReglas = 256

type palabraReglas struct {
	w      string
	reglas []int
}

var (
	reglaOnce    sync.Once
	reglaPfx     map[string][]palabraReglas // por los 3 primeros bytes de la palabra
	reglaSiempre reglaSet                   // reglas sin palabra obligatoria: corren siempre
	sinIndice    bool                       // gancho de pruebas: sin el filtro, para compararlo con la cadena entera
)

func cargarReglas() {
	reglaPfx = map[string][]palabraReglas{}
	for i, r := range iosRules {
		ws := requiredWords(r.re.String())
		if len(ws) == 0 {
			reglaSiempre[i/64] |= 1 << (i % 64)
		}
		for _, w := range ws {
			k := w[:3]
			found := false
			for j := range reglaPfx[k] {
				if reglaPfx[k][j].w == w {
					reglaPfx[k][j].reglas = append(reglaPfx[k][j].reglas, i)
					found = true
				}
			}
			if !found {
				reglaPfx[k] = append(reglaPfx[k], palabraReglas{w, []int{i}})
			}
		}
	}
}

// reglasPosibles: las reglas que una línea en minúsculas (low) puede cumplir; ok = false si no hay filtro (todas).
func reglasPosibles(line string) (set reglaSet, ok bool) {
	if sinIndice || len(iosRules) > maxReglas {
		return set, false
	}
	for i := 0; i < len(line); i++ {
		if line[i] >= 0x80 {
			return set, false
		}
	}
	reglaOnce.Do(cargarReglas)
	set = reglaSiempre
	low := strings.ToLower(line)
	for i := 0; i+3 <= len(low); i++ {
		for _, pr := range reglaPfx[low[i:i+3]] {
			if strings.HasPrefix(low[i:], pr.w) {
				for _, k := range pr.reglas {
					set[k/64] |= 1 << (k % 64)
				}
			}
		}
	}
	return set, true
}

func (s *reglaSet) tiene(i int) bool { return s[i/64]&(1<<(i%64)) != 0 }
