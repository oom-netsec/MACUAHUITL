package mask

import (
	"regexp"
	"strings"
)

// Command enmascara un comando tal como se teclea: IOS acepta abreviaturas («cry isa key X», «snmp-s comm X»,
// «ena sec X»), así que no se buscan las palabras enteras sino cualquier token que sea prefijo (2 o más letras, sin
// distinguir mayúsculas) de una palabra de secreto. Se tapa el valor: el siguiente token que no sea estructural (tipo
// de cifrado 0-9, algoritmo, hex/ascii, número de llave en las familias auth/priv/message-digest-key…). Si el valor es
// de tipo 0 se tapa también lo que siga hasta la palabra que cierra ese comando. Tapa de más a propósito.
//
// No toca lo que va tras un «|» (un filtro de salida no es un secreto), los comandos show ni el texto libre
// (description, remark, banner). Es para comandos tecleados o citados (terminal en modo config, CFGLOG, archive log,
// accounting); la configuración tal como la imprime el equipo la cubren las reglas de Apply.
//
// Devuelve el comando enmascarado y los valores que tapó (solo valores de 4 o más caracteres: nunca palabras clave ni
// estructurales), para quien quiera tapar su repetición por contenido.
func Command(cmd string) (string, []string) {
	out, vals := maskCommand(cmd, map[string]int{}, false)
	if sp := wordSpans(cmd); len(sp) > 0 {
		out, _ = cut(cmd, out, sp) // la lectura por espacios solo suma tramos
	}
	return out, vals
}

// cmdKeys: palabras de secreto; keyed: tras ellas el valor va después de números y algoritmos.
var cmdKeys = []struct {
	word  string
	keyed bool
}{
	{"secret", false}, {"password", false}, {"key", false}, {"key-string", false}, {"community", false}, {"token", false},
	{"pre-shared-key", false}, {"psk", false}, {"idtoken", false}, {"text", false},
	{"nthash", false}, {"authentication-key", true}, {"message-digest-key", true}, {"auth", true}, {"priv", true},
}

var (
	cmdToken  = regexp.MustCompile(`"[^"]*"|\S+`)
	cmdAlgo   = regexp.MustCompile(`(?i)^(?:md5|sha[\w-]*|hmac[\w-]*|aes[\w-]*|3?des|\d{3})$`)
	cmdPlain  = regexp.MustCompile(`(?i)^\s*(?:(?:no|default)\s+)*(?:(?:\d+\s+)?(?:description|remark)|banner|alias)\s`)
	cmdDigits = regexp.MustCompile(`^\d+$`)
	// Palabras que siguen a key/password pero son parte del comando, no el valor.
	cmdNotSecret = map[string]bool{"chain": true, "generate": true, "zeroize": true, "config-key": true, "export": true, "import": true, "exchange": true, "add": true, "delete": true, "keywrap": true}
)

// cmdKeyword dice si w es una palabra de secreto o su abreviatura (2 o más letras); keyed: de las familias auth/priv.
func cmdKeyword(w string, noToken bool) (ok, keyed bool) {
	w = strings.ToLower(w)
	if len(w) < 2 || w == "authentication" || w == "message-digest" { // palabras del comando, no del secreto
		return false, false
	}
	for _, k := range cmdKeys {
		if (strings.HasPrefix(k.word, w) || hyphenPrefix(k.word, w)) && !(noToken && k.word == "token") {
			ok, keyed = true, keyed || k.keyed
		}
	}
	return
}

// CommandKeyword dice si w es una palabra clave de Command (o una abreviatura de una): «pass», «sec», «co», «te»…
func CommandKeyword(w string) bool { ok, _ := cmdKeyword(w, false); return ok }

// noToken: en un texto citado cualquiera «token X» no es un secreto (solo lo es en un log de comandos o dentro de license smart).
func maskCommand(cmd string, counts map[string]int, noToken bool) (string, []string) {
	spans, vals := commandMasks(cmd, cmdToken, noToken)
	if len(spans) == 0 {
		return cmd, nil
	}
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		b.WriteString(cmd[last:sp[0]] + "<MASKED:secret>")
		last, counts["secret"] = sp[1], counts["secret"]+1
	}
	return b.String() + cmd[last:], vals
}

// cmdWord es la segunda lectura del comando, cortado solo por espacios: las comillas agrupan («password "ab cd"» tapa el
// valor entero), pero una cita desparejada antes de la palabra clave («0" "0000 enable secret "X») se tragaba «enable
// secret». Sus tramos solo se SUMAN a los de siempre (wordSpans + cut): nunca se elige entre lecturas.
var cmdWord = regexp.MustCompile(`\S+`)

// stepHook es un gancho de pruebas: cuenta los pasos de la búsqueda del valor (nil en producción).
var stepHook func()

const maxMods = 32 // modificadores entre la palabra clave y el valor («secret 0», «level 15»…)

// commandMasks: los tramos de cmd que Command tapa con el tokenizador tokens, y los valores (4 o más caracteres). Con
// cmdToken es la lectura de siempre, sin cambios.
func commandMasks(cmd string, tokens *regexp.Regexp, noToken bool) (spans [][2]int, vals []string) {
	words := tokens == cmdWord
	toks, lim := tokens.FindAllStringIndex(cmd, -1), len(cmd)
	for i, t := range toks {
		if cmd[t[0]:t[1]] == "|" { // lo que sigue a la barra es un filtro, no un secreto
			toks, lim = toks[:i], t[0]
			break
		}
	}
	tok := func(i int) string { return cmd[toks[i][0]:toks[i][1]] }
	first := 0
	if len(toks) > 0 && strings.EqualFold(tok(0), "do") {
		first = 1
	}
	if first < len(toks) && len(tok(first)) >= 2 && strings.HasPrefix("show", strings.ToLower(tok(first))) || cmdPlain.MatchString(cmd) {
		return nil, nil
	}
	for i := first; i < len(toks); i++ {
		ok, keyed := cmdKeyword(tok(i), noToken)
		if !ok {
			continue
		}
		j, zero := i+1, false
		for ; j < len(toks); j++ {
			if stepHook != nil {
				stepHook()
			}
			if j-i > maxMods {
				// shortcut: tras 32 modificadores se tapa desde la palabra clave hasta el fin (todo lo que esta y las
				// siguientes taparían queda adentro: nunca menos); sin el tope, cada clave recorría hasta el fin (cuadrático).
				// Los vals de esta clave y las siguientes no se juntan: hoy nadie fuera del paquete los usa para tapar.
				return append(spans, [2]int{toks[i+1][0], lim}), vals
			}
			w, lw := tok(j), strings.ToLower(tok(j))
			switch {
			case len(w) == 1 && w[0] >= '0' && w[0] <= '9':
				zero = w == "0"
			case cmdAlgo.MatchString(w), lw == "hex", lw == "ascii", lw == "encrypted", lw == "hash", lw == "plain", lw == "local", lw == "remote", lw == "create":
			case lw == "level" || lw == "address" || lw == "hostname" || lw == "ipv6": // lleva su operando
				j++
			case keyed && cmdDigits.MatchString(w) && j < len(toks)-1:
			default:
				goto value
			}
		}
	value:
		if j >= len(toks) {
			continue
		}
		v := tok(j)
		if k, _ := cmdKeyword(v, noToken); k || strings.HasPrefix(v, "<MASKED:") || isGuard(v) || cmdNotSecret[strings.ToLower(v)] {
			continue
		}
		end := toks[j][1]
		if words && v[0] == '"' && (len(v) == 1 || v[len(v)-1] != '"') { // cita abierta: hasta el token que la cierra o el fin
			for k := j + 1; k < len(toks); k++ {
				if end = toks[k][1]; strings.HasSuffix(tok(k), `"`) {
					break
				}
			}
		} else if zero && v[0] != '"' {
			more, _ := tail(cmd[end:lim])
			end += len(more)
		}
		spans = append(spans, [2]int{toks[j][0], end})
		if v = strings.Trim(v, `"`); len(v) >= 4 {
			vals = append(vals, v)
		}
		for i = j; i+1 < len(toks) && toks[i+1][0] < end; i++ {
		}
	}
	return spans, vals
}

// wordSpans: los tramos de la lectura por espacios, sobre el original y sobre la copia con los espacios Unicode
// normalizados (mismos índices: \S no corta en el NBSP). Solo para sumarlos a lo de siempre.
func wordSpans(cmd string) [][2]int {
	if strings.IndexByte(cmd, '"') < 0 {
		return nil
	}
	sp, _ := commandMasks(cmd, cmdWord, false)
	if n := normSpaces(cmd); n != cmd {
		s2, _ := commandMasks(n, cmdWord, false)
		sp = append(sp, s2...)
	}
	return sp
}

// hyphenPrefix: w abrevia cada segmento de word por separado («auth-key» de «authentication-key»).
func hyphenPrefix(word, w string) bool {
	a, b := strings.Split(word, "-"), strings.Split(w, "-")
	if len(a) != len(b) || len(a) == 1 {
		return false
	}
	for i := range a {
		if b[i] == "" || !strings.HasPrefix(a[i], b[i]) {
			return false
		}
	}
	return true
}
