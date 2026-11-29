package review

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"unicode/utf16"
	"unicode/utf8"
)

// utf16De dice si el comienzo de un archivo es UTF-16: con BOM y algún NUL (un BOM delante de texto UTF-8 o ANSI no lo
// es), o sin BOM si los NUL caen en las posiciones de UTF-16 (los bytes altos de un texto casi todo ASCII). be: big
// endian; bom: trae BOM (2 bytes).
func utf16De(head []byte) (be, bom, ok bool) {
	if bytes.IndexByte(head, 0) < 0 {
		return false, false, false
	}
	if len(head) >= 2 && head[0] == 0xFF && head[1] == 0xFE {
		return false, true, true
	}
	if len(head) >= 2 && head[0] == 0xFE && head[1] == 0xFF {
		return true, true, true
	}
	le, bigE, n := 0, 0, len(head)/2
	for i := 0; i+1 < len(head); i += 2 {
		switch {
		case head[i] != 0 && head[i+1] == 0:
			le++
		case head[i] == 0 && head[i+1] != 0:
			bigE++
		}
	}
	if n < 4 {
		return false, false, false
	}
	if le*10 >= n*9 {
		return false, false, true
	}
	if bigE*10 >= n*9 {
		return true, false, true
	}
	return false, false, false
}

// errMixto: lo que seguía no era UTF-16 (PowerShell 5.1 escribe UTF-16 con «>» y agrega ANSI con Add-Content): el
// archivo se salta como binario, como antes, en vez de darlo por revisado con la cola ilegible.
var errMixto = errors.New("review: UTF-16 mezclado con otra codificación")

// mixtoRacha: unidades seguidas con los dos bytes en ASCII de texto; en UTF-16 de verdad (casi todo ASCII) no aparecen.
// La kana japonesa (U+3000–U+30FF, byte alto 0x30) corta la racha. mixtoCola: una racha abierta al final del archivo
// (una línea ANSI corta agregada) también cuenta.
// shortcut: una cola ANSI de menos de 16 bytes sigue pasando por UTF-16; bajar mixtoCola si aparece en la práctica.
const (
	mixtoRacha = 16
	mixtoCola  = 8
)

// u16 pasa UTF-16 a UTF-8. Un surrogate suelto sale como U+FFFD sin comerse la unidad siguiente; un byte suelto al final
// se descarta; los demás errores de lectura (el tope, E/S) pasan tal cual.
type u16 struct {
	r      *bufio.Reader
	be     bool
	out    []byte
	pend   rune
	tiene  bool
	ascii2 int
}

func textoASCII(b byte) bool { return b >= 0x20 && b < 0x7F || b == '\t' || b == '\n' || b == '\r' }

func (u *u16) unidad() (rune, error) {
	if u.tiene {
		u.tiene = false
		return u.pend, nil
	}
	var b [2]byte
	if _, err := io.ReadFull(u.r, b[:]); err != nil {
		if err == io.ErrUnexpectedEOF {
			err = io.EOF
		}
		if err == io.EOF && u.ascii2 >= mixtoCola {
			err = errMixto
		}
		return 0, err
	}
	alto := b[1]
	if u.be {
		alto = b[0]
	}
	if textoASCII(b[0]) && textoASCII(b[1]) && alto != 0x30 {
		if u.ascii2++; u.ascii2 >= mixtoRacha {
			return 0, errMixto
		}
	} else {
		u.ascii2 = 0
	}
	if u.be {
		return rune(binary.BigEndian.Uint16(b[:])), nil
	}
	return rune(binary.LittleEndian.Uint16(b[:])), nil
}

func (u *u16) Read(p []byte) (int, error) {
	for len(u.out) == 0 {
		c, err := u.unidad()
		if err != nil {
			return 0, err
		}
		if c >= 0xD800 && c < 0xDC00 { // alto: con un bajo detrás forma el par
			c2, err := u.unidad()
			switch {
			case err == nil && c2 >= 0xDC00 && c2 < 0xE000:
				c = utf16.DecodeRune(c, c2)
			case err == nil:
				c, u.pend, u.tiene = utf8.RuneError, c2, true
			case err == io.EOF:
				c = utf8.RuneError
			default:
				return 0, err
			}
		} else if c >= 0xDC00 && c < 0xE000 { // bajo suelto
			c = utf8.RuneError
		}
		u.out = utf8.AppendRune(u.out[:0], c)
	}
	n := copy(p, u.out)
	u.out = u.out[n:]
	return n, nil
}
