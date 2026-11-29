package mask

import (
	"strings"
	"sync"
)

// kinds son los tipos de marcador que mask emite: los de las reglas más los que se escriben a mano.
var kinds = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{KindCertificate: true}
	for _, r := range iosRules {
		m[r.kind] = true
	}
	for _, k := range []string{"secret", "private-key", "psk", "snmp-community", "url-password", "token", "type7", "pki-password",
		"user-secret", "enable-secret", "snmp-auth", "snmp-user-auth", "snmp-user-priv", "wifi-psk", "line-password", "client-password",
		"manager-natid", "manager-regkey", "cts-pac", "transfer-password"} {
		m[k] = true
	}
	return m
})

// KnownKind dice si k es un tipo de marcador que mask emite. Un «<MASKED:x>» de un archivo con otro tipo es texto del
// archivo (puede ser el secreto mismo): quien lo muestre lo cuenta como «other».
func KnownKind(k string) bool { return kinds()[k] }

// kindOK: un tipo de marcador válido; el que viene del archivo puede traer cualquier cosa.
func kindOK(k string) bool { return KnownKind(k) }

// Span es un tramo de una línea que Line taparía: Start y Len en bytes de la línea original (sin ningún texto del
// secreto) y Kind, el tipo del marcador <MASKED:tipo> que lo reemplazaría.
type Span struct {
	Start, Len int
	Kind       string
}

// KindCertificate es el tipo de lo que el estado «chain» tapa (cabecera, cuerpo y quit de una cadena de certificados):
// no es un secreto, solo texto largo que Line no repite.
const KindCertificate = "certificate"

// LineSpans es la misma pasada de Line (con el mismo estado), pero devuelve los tramos de raw que taparía en vez del texto
// tapado. Los marcadores que raw ya traía no cuentan. Una línea omitida (cuerpo de una llave) es un tramo entero de tipo
// private-key. Si no se logra alinear raw con la salida, devuelve la línea entera con el tipo del primer marcador.
func (s *Stream) LineSpans(raw string) []Span {
	line, _ := splitEOL(raw)
	inChain := s.skip == "chain" // la cadena de certificados (pública) la tapa el estado «chain», no una llave privada
	out, ok := s.Line(raw)
	if !ok {
		if inChain {
			return []Span{{0, len(line), KindCertificate}}
		}
		return []Span{{0, len(line), "private-key"}}
	}
	if certChain.MatchString(line) {
		return []Span{{0, len(line), KindCertificate}}
	}
	if out == raw {
		return nil
	}
	marks := maskedMarker.FindAllStringIndex(out, -1)
	if len(marks) == 0 { // cambió sin marcador (p. ej. una marca de recorte): nada que reportar como tramo
		return nil
	}
	kind := func(m []int) string {
		if k := strings.TrimSuffix(strings.TrimPrefix(out[m[0]:m[1]], "<MASKED:"), ">"); kindOK(k) {
			return k
		}
		return "other"
	}
	var sp []Span
	pos, o := 0, 0 // pos en raw, o en out
	for i := 0; i < len(marks); i++ {
		m := marks[i]
		lit := out[o:m[0]]
		if !strings.HasPrefix(raw[pos:], lit) {
			return []Span{{0, len(line), kind(marks[0])}}
		}
		pos += len(lit)
		// marcadores seguidos sin texto entre ellos son un solo tramo
		j := i
		for j+1 < len(marks) && marks[j+1][0] == marks[j][1] {
			j++
		}
		o = marks[j][1]
		var end int
		if j+1 < len(marks) {
			next := out[o:marks[j+1][0]]
			end = strings.Index(raw[pos:], next)
			if end < 0 {
				return []Span{{0, len(line), kind(marks[0])}}
			}
			end += pos
		} else {
			tail := out[o:]
			if !strings.HasSuffix(raw[pos:], tail) {
				return []Span{{0, len(line), kind(marks[0])}}
			}
			end = len(raw) - len(tail)
		}
		if raw[pos:end] != out[m[0]:marks[j][1]] { // el marcador ya estaba en raw
			sp = append(sp, Span{pos, end - pos, kind(m)})
		}
		pos = end
		i = j
	}
	return sp
}
