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
	// ruido conocido del grupo entropy
	ipv6Re  = regexp.MustCompile(`^[0-9A-Fa-f:.]+(?:%[\w/.-]+)?(?:/\d{1,3})?$`)
	uuidRe  = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	fileRe  = regexp.MustCompile(`(?i)\.(?:bin|tar|tgz|gz|bz2|xz|zip|pkg|swi|spa|cop|iso|img|ova|rpm|deb|dmg|cfg|conf|log|txt|csv|pcap|pcapng)$`)
	imageRe = regexp.MustCompile(`\d{2,3}-\d+\.[A-Za-z]\w*$|^[A-Z0-9]+(?:[-_][A-Z0-9]+)+$`) // versión de IOS (152-7.E4) o NOMBRE-EN-MAYUSCULAS
	ifaceRe = regexp.MustCompile(`(?i)^(?:(?:ten|twenty-?five|forty|hundred|two|four)?gig(?:abit)?(?:e|ethernet)|fastethernet|ethernet|port-channel|loopback|tunnel|vlan|serial|management|bdi|nve|bundle-ether)\d+(?:[/.:]\d+)*$`)
	tpRe    = regexp.MustCompile(`^TP-self-signed-\d+$`)
	// llave pública de OpenSSH: el cuerpo es público
	sshKeyRe = regexp.MustCompile(`(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+([A-Za-z0-9+/=]+)`)
	pemBegin = regexp.MustCompile(`^\s*-----BEGIN CERTIFICATE-----`)
	pemEnd   = regexp.MustCompile(`^\s*-----END CERTIFICATE-----`)
	b64Line  = regexp.MustCompile(`^\s*[A-Za-z0-9+/=]+\s*$`)
	// valores de keyword que no son secretos: un número o el nombre de un algoritmo (aes256-cbc, hmac-sha2-256)
	numRe   = regexp.MustCompile(`^[\d.,]+$`)
	algoRe  = regexp.MustCompile(`(?i)^(?:aes|3?des|sha|md5|rsa|ecdsa|dsa|hmac|chacha20|poly1305|camellia|blowfish|rc4|cbc|gcm|ctr|ecb|ccm|ed25519|ecdh|dh|nistp|curve25519|\d)\d*$`)
	kwEmpty = map[string]bool{"null": true, "none": true, "true": true, "false": true, "nil": true, "undefined": true, "string": true}
)

type group struct {
	locs    []Finding // de más a menos entropía (a igual puntaje, por aparición)
	scores  []float64
	missing int
}

// heur lleva el estado del archivo: inCert es que va dentro de un bloque -----BEGIN CERTIFICATE-----.
type heur struct {
	groups map[string]*group
	inCert bool
}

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

// add anota el tramo s:e de la línea con su puntaje (entropía). El grupo guarda las HeurPerGroup ubicaciones de mayor
// puntaje; la columna y el largo solo se calculan si la ubicación entra.
func (h *heur) add(rule string, line int64, tr *colTr, s, e int, score float64) {
	g := h.groups[rule]
	if g == nil {
		g = &group{}
		h.groups[rule] = g
	}
	full := len(g.locs) >= HeurPerGroup
	if full {
		g.missing++ // el que sale del grupo (o este mismo) pasa a la cuenta de «y N más»
		if score <= g.scores[len(g.scores)-1] {
			return
		}
		g.locs, g.scores = g.locs[:len(g.locs)-1], g.scores[:len(g.scores)-1]
	}
	i := len(g.scores)
	for i > 0 && g.scores[i-1] < score {
		i--
	}
	f := Finding{Line: line, Col: tr.at(s), Length: utf8.RuneCountInString(tr.s[s:e]), Rule: rule, Confidence: ConfHeuristic}
	g.locs = append(g.locs[:i], append([]Finding{f}, g.locs[i:]...)...)
	g.scores = append(g.scores[:i], append([]float64{score}, g.scores[i:]...)...)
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

// isAlgo: todos los tramos del valor son nombres de algoritmo o números (aes256-cbc, hmac-sha2-256).
func isAlgo(v string) bool {
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == '-' || r == '_' || r == ',' || r == '/' || r == ' ' }) {
		if !algoRe.MatchString(p) {
			return false
		}
	}
	return v != ""
}

// noisy: ruido conocido que parece llave y no lo es.
func noisy(t string) bool {
	return strings.Count(t, ":") >= 2 && ipv6Re.MatchString(t) || uuidRe.MatchString(t) || fileRe.MatchString(t) ||
		imageRe.MatchString(t) || ifaceRe.MatchString(t) || tpRe.MatchString(t)
}

func (h *heur) line(n int64, raw string, spans []mask.Span) {
	if h.inCert { // el cuerpo de un certificado es público
		if !pemEnd.MatchString(raw) && b64Line.MatchString(raw) {
			return
		}
		h.inCert = false
		if pemEnd.MatchString(raw) {
			return
		}
	}
	if pemBegin.MatchString(raw) {
		h.inCert = true
		return
	}
	if len(raw) < entropyMinLen && !strings.ContainsAny(raw, ":=") {
		return
	}
	b := []byte(raw)
	for _, m := range markerRe.FindAllStringSubmatchIndex(raw, -1) {
		if mask.KnownKind(raw[m[2]:m[3]]) { // un marcador falso no esconde lo que lleva dentro
			blank(b, m[0], m[1])
		}
	}
	for _, m := range sshKeyRe.FindAllSubmatchIndex(b, -1) {
		blank(b, m[2], m[3])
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
		if len(v) < 4 || kwEmpty[strings.ToLower(v)] || strings.Trim(v, "*x•.-") == "" || numRe.MatchString(v) || isAlgo(v) {
			continue
		}
		h.add(RuleKeyword, n, tk, s, e, entropy(v))
		blank(b, s, e)
	}
	for _, m := range tokRe.FindAllIndex(b, -1) {
		tok := raw[m[0]:m[1]]
		if utf8.RuneCountInString(tok) < entropyMinLen || hexRe.MatchString(tok) || isPath(tok) || !mixed(tok) || noisy(tok) {
			continue
		}
		if en := entropy(tok); en >= entropyMinBits {
			h.add(RuleEntropy, n, te, m[0], m[1], en)
		}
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
