package review

import (
	"math"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/oom-netsec/MACUAHUITL/internal/mask"
)

// Reglas heurísticas.
const (
	RuleEntropy = "entropy"
	RuleKeyword = "keyword"
)

var (
	// «key/secret/password/token» seguido de un valor en JSON, YAML o clave=valor (formatos que mask no conoce).
	kwRe  = regexp.MustCompile(`(?i)["']?[\w.-]*(?:key|secret|password|token)[\w.-]*["']?\s*[:=]\s*(?:"([^"]*)"|'([^']*)'|([^\s"',;{}\[\]]+))`)
	hexRe = regexp.MustCompile(`^(?:0[xX])?[0-9a-fA-F]+$`)
	// delimitadores de un token (el «=» de relleno de base64 no lo es)
	tokRe = regexp.MustCompile(`[^\s"',;(){}\[\]<>|]+`)
	// valores que son ausencia de valor, no un secreto
	kwEmpty = map[string]bool{"null": true, "none": true, "true": true, "false": true, "nil": true, "undefined": true, "string": true}
)

type group struct {
	locs    []Finding
	missing int
}

type heur struct{ groups map[string]*group }

func newHeur() *heur { return &heur{groups: map[string]*group{}} }

// colHook cuenta los cálculos de columna en las pruebas; nil en producción.
var colHook func()

// colTr calcula columnas en runas de forma incremental: las posiciones que se piden van de menor a mayor, así que cada
// byte de la línea se cuenta una sola vez aunque se pidan muchas columnas.
type colTr struct {
	s    string
	b, r int
}

func (c *colTr) at(start int) int {
	if colHook != nil {
		colHook()
	}
	c.r += utf8.RuneCountInString(c.s[c.b:start])
	c.b = start
	return c.r + 1
}

// add anota el tramo s:e de la línea; la columna y el largo solo se calculan si cabe en el grupo.
func (h *heur) add(rule string, line int64, tr *colTr, s, e int) {
	g := h.groups[rule]
	if g == nil {
		g = &group{}
		h.groups[rule] = g
	}
	if len(g.locs) < HeurPerGroup {
		g.locs = append(g.locs, Finding{Line: line, Col: tr.at(s), Length: utf8.RuneCountInString(tr.s[s:e]), Rule: rule, Confidence: ConfHeuristic})
		return
	}
	g.missing++
}

// out: por regla, las primeras ubicaciones y, si hubo más, un resumen con line = 0 y la cuenta en length.
func (h *heur) out() (fs []Finding) {
	for _, rule := range []string{RuleEntropy, RuleKeyword} {
		if g := h.groups[rule]; g != nil {
			fs = append(fs, g.locs...)
			if g.missing > 0 {
				fs = append(fs, Finding{Rule: rule, Length: g.missing, Confidence: ConfHeuristic})
			}
		}
	}
	return fs
}

// blank tapa con espacios (mismo largo en bytes) lo que no debe verse como candidato.
func blank(b []byte, s, e int) {
	for i := s; i < e && i < len(b); i++ {
		b[i] = ' '
	}
}

func (h *heur) line(n int64, raw string, spans []mask.Span) {
	if len(raw) < entropyMinLen && !strings.ContainsAny(raw, ":=") {
		return
	}
	b := []byte(raw)
	for _, m := range markerRe.FindAllStringIndex(raw, -1) {
		blank(b, m[0], m[1])
	}
	for _, s := range spans { // lo que una regla ya reporta no se reporta dos veces
		blank(b, s.Start, s.Start+s.Len)
	}
	tk, te := &colTr{s: raw}, &colTr{s: raw}
	for _, m := range kwRe.FindAllSubmatchIndex(b, -1) {
		s, e := -1, -1
		for g := 1; g <= 3; g++ {
			if m[2*g] >= 0 {
				s, e = m[2*g], m[2*g+1]
			}
		}
		v := strings.TrimSpace(string(b[s:e]))
		if len(v) < 4 || kwEmpty[strings.ToLower(v)] || strings.Trim(v, "*x•.-") == "" {
			continue
		}
		h.add(RuleKeyword, n, tk, s, e)
		blank(b, s, e)
	}
	for _, m := range tokRe.FindAllIndex(b, -1) {
		tok := raw[m[0]:m[1]]
		if utf8.RuneCountInString(tok) < entropyMinLen || hexRe.MatchString(tok) || isPath(tok) || !mixed(tok) || entropy(tok) < entropyMinBits {
			continue
		}
		h.add(RuleEntropy, n, te, m[0], m[1])
	}
}

func isPath(t string) bool {
	return strings.HasPrefix(t, "/") || strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") || strings.HasPrefix(t, "~") ||
		strings.Contains(t, `\`) || strings.Contains(t, "://") || (len(t) > 2 && t[1] == ':' && t[2] == '/')
}

// mixed: tiene letras y dígitos (o mayúsculas y minúsculas); una palabra larga de un solo tipo no es una llave.
func mixed(t string) bool {
	var up, lo, dg bool
	for _, r := range t {
		switch {
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= 'a' && r <= 'z':
			lo = true
		case r >= '0' && r <= '9':
			dg = true
		}
	}
	return (up || lo) && dg || up && lo
}

func entropy(s string) float64 {
	cnt := map[rune]int{}
	n := 0
	for _, r := range s {
		cnt[r]++
		n++
	}
	var e float64
	for _, c := range cnt {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}
