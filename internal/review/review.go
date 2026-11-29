// Package review revisa evidencia ya capturada (carpeta, .zip o archivo) antes de mandarla a TAC: qué quedó tapado y si
// algo parece un secreto a la vista. Solo lee; nunca extrae a disco y nunca devuelve el texto de un secreto, solo su
// ubicación (línea, columna y largo en runas) y la regla. Solo importa mask y la biblioteca estándar.
package review

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/oom-netsec/MACUAHUITL/internal/mask"
	"github.com/oom-netsec/MACUAHUITL/internal/sys"
)

// Códigos estables de archivo saltado.
const (
	SkipBinary     = "review.skip.binary"
	SkipTooBig     = "review.skip.too_big"
	SkipZipLimit   = "review.skip.zip_limit"
	SkipUnreadable = "review.skip.unreadable"
	SkipLongLine   = "review.skip.long_line"
)

// Confianza de un hallazgo.
const (
	ConfRule      = "rule"
	ConfHeuristic = "heuristic"
)

// Límites (la evidencia puede venir de afuera). Son variables para que las pruebas los achiquen.
var (
	MaxFileBytes   int64 = 256 << 20
	MaxZipTotal    int64 = 2 << 30
	MaxZipEntries        = 10000
	MaxMaskedKinds       = 64      // tipos distintos de marcador por archivo; el resto suma en «other»
	MaxLineBytes         = 1 << 20 // una línea más larga salta el archivo
	MaxZipRatio    int64 = 200
	MaxRuleFinds         = 200
	HeurPerGroup         = 5
	binarySniff          = 8 << 10
	entropyMinLen        = 20
	entropyMinBits       = 4.0
)

// Finding es un hallazgo: dónde está y por qué regla, nunca el texto. Line = 0 es el resumen de un grupo heurístico
// («y N más»): Length trae la cuenta de los que faltan.
type Finding struct {
	Line       int64
	Col        int
	Length     int
	Rule       string
	Confidence string
}

// File es el resultado de un archivo.
type File struct {
	Name        string // relativo a la ruta pedida; en un zip, «trabajo.zip!/R1/show_run.txt»; saneado para mostrar
	Masked      map[string]int64
	Findings    []Finding
	Lines       int64
	SkippedCode string // vacío si se revisó
}

// Summary suma los archivos de una revisión.
type Summary struct {
	Files, Skipped, Lines           int64
	Masked                          map[string]int64
	FindingsRule, FindingsHeuristic int64
}

// Add suma un archivo al resumen.
func (s *Summary) Add(f File) {
	s.Files++
	if f.SkippedCode != "" {
		s.Skipped++
		return
	}
	s.Lines += f.Lines
	if s.Masked == nil {
		s.Masked = map[string]int64{}
	}
	for k, v := range f.Masked {
		if _, ok := s.Masked[k]; !ok && len(s.Masked) >= MaxMaskedKinds { // el resumen también acota los tipos
			k = "other"
		}
		s.Masked[k] += v
	}
	for _, x := range f.Findings {
		if x.Confidence == ConfRule {
			if x.Rule == "more" { // los que pasan del tope: la cuenta va en Length
				s.FindingsRule += int64(x.Length)
			} else {
				s.FindingsRule++
			}
		} else if x.Line > 0 {
			s.FindingsHeuristic++
		} else {
			s.FindingsHeuristic += int64(x.Length)
		}
	}
}

// Run revisa p (carpeta, .zip o archivo) y llama a emit con cada archivo, en orden. Si ctx se cancela devuelve ctx.Err().
func Run(ctx context.Context, p, platform string, emit func(File)) (Summary, error) {
	var sum Summary
	out := func(f File) { sum.Add(f); emit(f) }
	p, err := filepath.EvalSymlinks(p) // una raíz que es un enlace a carpeta se recorre
	if err != nil {
		return sum, err
	}
	st, err := os.Stat(p)
	if err != nil {
		return sum, err
	}
	switch {
	case st.IsDir():
		err = filepath.WalkDir(p, func(fp string, d fs.DirEntry, werr error) error {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			rel, _ := filepath.Rel(p, fp)
			name := filepath.ToSlash(rel)
			if werr != nil {
				if fp == p {
					return werr
				}
				out(File{Name: display(name), SkippedCode: SkipUnreadable})
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() { // enlaces (no se siguen), tuberías, dispositivos
				out(File{Name: display(name), SkippedCode: SkipUnreadable})
				return nil
			}
			return one(ctx, fp, name, platform, out)
		})
	case !st.Mode().IsRegular(): // una tubería o un dispositivo bloquearía el open
		out(File{Name: display(filepath.Base(p)), SkippedCode: SkipUnreadable})
	default:
		err = one(ctx, p, filepath.Base(p), platform, out)
	}
	return sum, err
}

// antesDeAbrir es un gancho de pruebas: corre justo antes de abrir un archivo.
var antesDeAbrir func(fp string)

func one(ctx context.Context, fp, name, platform string, out func(File)) error {
	if antesDeAbrir != nil {
		antesDeAbrir(fp)
	}
	if strings.EqualFold(filepath.Ext(fp), ".zip") {
		return zipFile(ctx, fp, name, platform, out)
	}
	f, err := sys.OpenRegularNoFollow(fp) // sin bloquearse en una tubería ni seguir un enlace cambiado tras el recorrido
	if err != nil {
		out(File{Name: display(name), SkippedCode: SkipUnreadable})
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		out(File{Name: display(name), SkippedCode: SkipUnreadable})
		return nil
	}
	if st.Size() > MaxFileBytes {
		out(File{Name: display(name), SkippedCode: SkipTooBig})
		return nil
	}
	r, err := scan(ctx, f, platform, MaxFileBytes)
	r.Name = display(name)
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	out(r)
	return nil
}

func zipFile(ctx context.Context, fp, name, platform string, out func(File)) error {
	f, err := sys.OpenRegularNoFollow(fp) // sin bloquearse en una tubería ni seguir un enlace cambiado tras el recorrido
	if err != nil {
		out(File{Name: display(name), SkippedCode: SkipUnreadable})
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		out(File{Name: display(name), SkippedCode: SkipUnreadable})
		return nil
	}
	// las entradas se cuentan antes de que zip.NewReader cargue el directorio entero en memoria (lee cabeceras hasta dar
	// con una inválida, sin hacer caso de la cantidad declarada)
	if zipCabeceras(ctx, f, st.Size(), MaxZipEntries) > MaxZipEntries {
		out(File{Name: display(name), SkippedCode: SkipZipLimit})
		return nil
	}
	if err := ctx.Err(); err != nil { // se canceló mientras contaba: no se carga el directorio
		return err
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		out(File{Name: display(name), SkippedCode: SkipUnreadable})
		return nil
	}
	if len(zr.File) > MaxZipEntries {
		out(File{Name: display(name), SkippedCode: SkipZipLimit})
		return nil
	}
	var total int64
	for _, e := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.FileInfo().IsDir() {
			continue
		}
		en := display(name + "!/" + e.Name)
		skip := func(code string) { out(File{Name: en, SkippedCode: code}) }
		switch {
		case unsafeName(e.Name):
			skip(SkipZipLimit)
		case !e.Mode().IsRegular():
			skip(SkipUnreadable)
		case int64(e.UncompressedSize64) > MaxFileBytes || e.UncompressedSize64 > uint64(1)<<62:
			skip(SkipTooBig)
		case total+int64(e.UncompressedSize64) > MaxZipTotal:
			skip(SkipZipLimit)
		case e.UncompressedSize64 > 0 && (e.CompressedSize64 == 0 || int64(e.UncompressedSize64/e.CompressedSize64) > MaxZipRatio):
			skip(SkipZipLimit)
		default:
			total += int64(e.UncompressedSize64)
			rc, err := e.Open()
			if err != nil {
				skip(SkipUnreadable)
				continue
			}
			// el tamaño declarado puede mentir: se lee con tope propio, por entrada y en total
			lim := min(MaxFileBytes, int64(e.UncompressedSize64))
			r, serr := scan(ctx, rc, platform, lim)
			rc.Close()
			r.Name = en
			if serr != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			if r.SkippedCode == SkipTooBig && int64(e.UncompressedSize64) <= MaxFileBytes {
				r.SkippedCode = SkipZipLimit // mintió: más datos de los declarados
			}
			out(r)
		}
	}
	return nil
}

// zipCabeceras cuenta las firmas de cabecera del directorio central («PK\x01\x02») en todo el archivo, hasta pasar de
// max. Cada entrada que carga zip.NewReader empieza con una, así que es un tope que la cantidad declarada no engaña.
// shortcut: lee el .zip entero (segundos por GiB en disco lento); sumar los largos de cada cabecera desde el directorio
// lo acotaría a su tamaño si hace falta.
func zipCabeceras(ctx context.Context, r io.ReaderAt, size int64, max int) int {
	sig := []byte("PK\x01\x02")
	buf := make([]byte, 64<<10)
	n, off := 0, int64(0)
	for off < size && n <= max && ctx.Err() == nil {
		k, err := r.ReadAt(buf, off)
		if k <= len(sig)-1 {
			break
		}
		n += bytes.Count(buf[:k], sig)
		if err != nil {
			break
		}
		off += int64(k - (len(sig) - 1)) // solapa 3 bytes: una firma partida entre dos lecturas se cuenta en la siguiente
	}
	return n
}

func unsafeName(n string) bool {
	n = strings.ReplaceAll(n, `\`, "/")
	if n == "" || strings.HasPrefix(n, "/") || (len(n) >= 2 && n[1] == ':') {
		return true
	}
	for _, seg := range strings.Split(path.Clean("/"+n), "/") {
		if seg == ".." {
			return true
		}
	}
	for _, seg := range strings.Split(n, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// display sanea un nombre para mostrarlo: sin controles ni caracteres de formato, y UTF-8 válido.
func display(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			return '?'
		}
		return r
	}, s)
}

var errTooBig = errors.New("review: archivo demasiado grande")

type capReader struct {
	r io.Reader
	n int64 // bytes que aún se dejan pasar
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n <= 0 {
		return 0, errTooBig
	}
	if int64(len(p)) > c.n {
		p = p[:c.n]
	}
	n, err := c.r.Read(p)
	c.n -= int64(n)
	return n, err
}

var errLongLine = errors.New("review: línea demasiado larga")

// readLine lee una línea (con su \n) sin pasar de max bytes: no carga una línea gigante entera.
func readLine(br *bufio.Reader, max int) (string, error) {
	var buf []byte
	for {
		b, err := br.ReadSlice('\n')
		if len(buf)+len(b) > max {
			return "", errLongLine
		}
		if err == bufio.ErrBufferFull {
			buf = append(buf, b...)
			continue
		}
		if buf == nil {
			return string(b), err
		}
		return string(append(buf, b...)), err
	}
}

// maskedKind: el tipo viene del archivo; solo cuenta con su propio nombre si tiene forma de tipo y hay lugar.
func maskedKind(seen map[string]int64, k string) string {
	if !mask.KnownKind(k) { // un tipo que mask no emite es texto del archivo
		return "other"
	}
	if _, ok := seen[k]; !ok && len(seen) >= MaxMaskedKinds {
		return "other"
	}
	return k
}

var markerRe = regexp.MustCompile(`<MASKED:([^>]*)>`)

// scan revisa un flujo línea a línea. limit: bytes máximos; pasado el tope el archivo se salta con too_big.
func scan(ctx context.Context, r io.Reader, platform string, limit int64) (File, error) {
	// un byte más que el tope: así se distingue «justo el tope» de «más»
	br := bufio.NewReaderSize(&capReader{r: r, n: limit + 1}, 64<<10)
	head, _ := br.Peek(binarySniff)
	if be, bom, ok := utf16De(head); ok { // lo que deja PowerShell con «>»: se revisa como texto
		if bom {
			br.Discard(2)
		}
		br = bufio.NewReaderSize(&u16{r: br, be: be}, 64<<10)
	} else if strings.IndexByte(string(head), 0) >= 0 {
		return File{SkippedCode: SkipBinary}, nil
	}
	f := File{Masked: map[string]int64{}}
	st := mask.Stream{Platform: platform}
	h := newHeur()
	var rules []Finding
	more := 0 // hallazgos por regla que pasan del tope: van en uno final «more» con su cuenta
	for {
		chunk, err := readLine(br, MaxLineBytes)
		for _, line := range splitCR(chunk) {
			f.Lines++
			if cerr := ctx.Err(); cerr != nil {
				return File{}, cerr
			}
			for _, m := range markerRe.FindAllStringSubmatch(line, -1) {
				f.Masked[maskedKind(f.Masked, m[1])]++
			}
			spans := st.LineSpans(line)
			for _, s := range spans {
				if s.Kind == mask.KindCertificate { // la cadena de certificados es pública
					continue
				}
				if len(rules) < MaxRuleFinds {
					rules = append(rules, Finding{Line: f.Lines, Col: col(line, s.Start), Length: utf8.RuneCountInString(line[s.Start : s.Start+s.Len]), Rule: s.Kind, Confidence: ConfRule})
				} else {
					more++
				}
			}
			h.line(f.Lines, line, spans)
		}
		if err != nil {
			if errors.Is(err, errTooBig) {
				return File{SkippedCode: SkipTooBig}, nil
			}
			if errors.Is(err, errLongLine) {
				return File{SkippedCode: SkipLongLine}, nil
			}
			if errors.Is(err, errMixto) {
				return File{SkippedCode: SkipBinary}, nil
			}
			if err != io.EOF {
				return File{SkippedCode: SkipUnreadable}, err
			}
			break
		}
	}
	if len(f.Masked) == 0 {
		f.Masked = nil
	}
	if more > 0 {
		rules = append(rules, Finding{Rule: "more", Confidence: ConfRule, Length: more})
	}
	f.Findings = append(rules, h.out()...)
	return f, nil
}

// splitCR parte en líneas un trozo que trae «\r» sueltos (archivos separados solo con CR): cada uno pasa a «\n», que
// es el fin de línea que conocen mask y las reglas ancladas. «\r\n» queda igual.
func splitCR(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' && (i+1 == len(s) || s[i+1] != '\n') {
			out = append(out, s[start:i]+"\n")
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func col(line string, start int) int { return utf8.RuneCountInString(line[:start]) + 1 }
