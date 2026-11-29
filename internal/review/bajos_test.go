package review

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16Bytes(s string, be, bom bool) []byte {
	var b bytes.Buffer
	if bom {
		if be {
			b.Write([]byte{0xFE, 0xFF})
		} else {
			b.Write([]byte{0xFF, 0xFE})
		}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if be {
			binary.Write(&b, binary.BigEndian, u)
		} else {
			binary.Write(&b, binary.LittleEndian, u)
		}
	}
	return b.Bytes()
}

// Un archivo UTF-16 (lo que deja PowerShell con «>») se revisa como texto: no se salta como binario y la columna es la
// del texto.
func TestUTF16SeRevisa(t *testing.T) {
	d := t.TempDir()
	cuerpo := "hostname R1\nenable secret 5 " + secreto + "\nfin ñ\n"
	for n, b := range map[string][]byte{"le.txt": utf16Bytes(cuerpo, false, true), "be.txt": utf16Bytes(cuerpo, true, true), "lesinbom.txt": utf16Bytes(cuerpo, false, false)} {
		os.WriteFile(filepath.Join(d, n), b, 0o600)
	}
	// el secreto en la primera línea: el BOM no cuenta como columna
	os.WriteFile(filepath.Join(d, "primera.txt"), utf16Bytes("enable secret 5 "+secreto+"\n", false, true), 0o600)
	got, _ := collect(t, d)
	if f := got["primera.txt"]; len(f.Findings) != 1 || f.Findings[0].Line != 1 || f.Findings[0].Col != 17 {
		t.Errorf("primera.txt: %+v", f)
	}
	for _, n := range []string{"le.txt", "be.txt", "lesinbom.txt"} {
		f := got[n]
		if f.SkippedCode != "" || f.Lines != 3 || len(f.Findings) != 1 || f.Findings[0].Line != 2 || f.Findings[0].Col != 17 {
			t.Errorf("%s: %+v", n, f)
		}
	}
}

// Un zip cuyo registro final declara más entradas de las que trae no hace cargar nada: no se puede leer.
func TestZipDirectorioInflado(t *testing.T) {
	p := mkZip(t, func(w *zip.Writer) { entry(w, "a.txt", "x\n") })
	b, _ := os.ReadFile(p)
	i := bytes.LastIndex(b, []byte("PK\x05\x06"))
	binary.LittleEndian.PutUint16(b[i+8:], 0xFFFE)
	binary.LittleEndian.PutUint16(b[i+10:], 0xFFFE)
	os.WriteFile(p, b, 0o600)
	got, _ := collect(t, p)
	if len(got) != 1 || got["trabajo.zip"].SkippedCode != SkipUnreadable {
		t.Fatalf("%+v", got)
	}
}

// Un zip con muchas más entradas que el tope no se carga en memoria para contarlas.
func TestZipMuchasEntradasSinCargarlas(t *testing.T) {
	p := mkZip(t, func(w *zip.Writer) {
		for i := 0; i < 200000; i++ {
			w.CreateHeader(&zip.FileHeader{Name: fmt.Sprint(i), Method: zip.Store})
		}
	})
	var a, z runtime.MemStats
	runtime.ReadMemStats(&a)
	got, _ := collect(t, p)
	runtime.ReadMemStats(&z)
	if got["trabajo.zip"].SkippedCode != SkipZipLimit {
		t.Fatalf("%+v", got)
	}
	if n := z.TotalAlloc - a.TotalAlloc; n > 4<<20 { // el directorio entero son decenas de MB
		t.Fatalf("asignó %d bytes", n)
	}
}

// La cantidad declarada no engaña el tope: 200 000 entradas con un registro final que dice 3392 (200000 mod 65536) se
// saltan sin cargar el directorio (zip.NewReader lee cabeceras hasta dar con una inválida).
func TestZipCantidadFalsa(t *testing.T) {
	p := mkZip(t, func(w *zip.Writer) {
		for i := 0; i < 200000; i++ {
			w.CreateHeader(&zip.FileHeader{Name: fmt.Sprint(i), Method: zip.Store})
		}
	})
	b, _ := os.ReadFile(p)
	i := bytes.LastIndex(b, []byte("PK\x05\x06"))
	binary.LittleEndian.PutUint16(b[i+8:], 3392)
	binary.LittleEndian.PutUint16(b[i+10:], 3392)
	if j := bytes.LastIndex(b, []byte("PK\x06\x07")); j >= 0 { // sin zip64: Go se queda con lo que dice el registro final
		copy(b[j:], "XXXX")
	}
	os.WriteFile(p, b, 0o600)
	var a, z runtime.MemStats
	runtime.ReadMemStats(&a)
	got, _ := collect(t, p)
	runtime.ReadMemStats(&z)
	if got["trabajo.zip"].SkippedCode != SkipZipLimit {
		t.Fatalf("%+v", got)
	}
	if n := z.TotalAlloc - a.TotalAlloc; n > 4<<20 {
		t.Fatalf("asignó %d bytes", n)
	}
}

// Un .zip corto que termina en una firma no rompe nada.
func TestZipCortoConFirma(t *testing.T) {
	d := t.TempDir()
	write(t, d, "x.zip", "PK\x05\x06abc")
	write(t, d, "y.zip", "PK\x01\x02")
	got, _ := collect(t, d)
	if got["x.zip"].SkippedCode != SkipUnreadable || got["y.zip"].SkippedCode != SkipUnreadable {
		t.Fatalf("%+v", got)
	}
}

// UTF-16 de bordes: un carácter fuera del BMP cuenta como una columna, un surrogate suelto no se come el fin de línea,
// lo que sigue en otra codificación se salta como binario, y un BOM delante de UTF-8 no lo vuelve UTF-16.
func TestUTF16Bordes(t *testing.T) {
	d := t.TempDir()
	raro := append(utf16Bytes("x", false, true), 0x00, 0xDC) // un bajo suelto
	raro = append(raro, utf16Bytes("\nenable secret 5 "+secreto+"\n", false, false)...)
	os.WriteFile(filepath.Join(d, "emoji.txt"), utf16Bytes("😀 enable secret 5 "+secreto+"\n", false, true), 0o600)
	os.WriteFile(filepath.Join(d, "suelto.txt"), raro, 0o600)
	os.WriteFile(filepath.Join(d, "mixto.txt"), append(utf16Bytes("hostname R1\n", false, true), "enable secret 5 "+secreto+"\n"...), 0o600)
	os.WriteFile(filepath.Join(d, "bomutf8.txt"), append([]byte{0xFF, 0xFE}, "hostname R1\nenable secret 5 "+secreto+"\n"...), 0o600)
	alto := append(utf16Bytes("x", false, true), 0x00, 0xD8) // un alto sin su bajo
	alto = append(alto, utf16Bytes("\nenable secret 5 "+secreto+"\n", false, false)...)
	os.WriteFile(filepath.Join(d, "alto.txt"), alto, 0o600)
	// 70 % de pares «letra, NUL»: lejos del 90 % de un texto UTF-16
	os.WriteFile(filepath.Join(d, "casi.bin"), bytes.Repeat([]byte{'a', 0, 'b', 0, 'c', 0, 'd', 0, 'e', 0, 'f', 0, 'g', 0, 1, 2, 3, 4, 5, 6}, 200), 0o600)
	got, _ := collect(t, d)
	if f := got["emoji.txt"]; len(f.Findings) != 1 || f.Findings[0].Col != 19 {
		t.Errorf("emoji: %+v", f)
	}
	if f := got["suelto.txt"]; f.Lines != 2 || len(f.Findings) != 1 || f.Findings[0].Line != 2 {
		t.Errorf("suelto: %+v", f)
	}
	if f := got["alto.txt"]; f.Lines != 2 || len(f.Findings) != 1 || f.Findings[0].Line != 2 {
		t.Errorf("alto: %+v", f)
	}
	if f := got["mixto.txt"]; f.SkippedCode != SkipBinary {
		t.Errorf("mixto: %+v", f)
	}
	if f := got["bomutf8.txt"]; f.SkippedCode != "" || len(f.Findings) != 1 || f.Findings[0].Line != 2 {
		t.Errorf("bom con utf-8: %+v", f)
	}
	if f := got["casi.bin"]; f.SkippedCode != SkipBinary {
		t.Errorf("casi.bin: %+v", f)
	}
}

type lectorEIO struct {
	b []byte
	n int
}

func (l *lectorEIO) Read(p []byte) (int, error) {
	if l.n >= len(l.b) {
		return 0, errors.New("EIO")
	}
	k := copy(p, l.b[l.n:min(len(l.b), l.n+len(p))])
	l.n += k
	return k, nil
}

// En UTF-16 un error de lectura o el tope no se dan por fin del archivo.
func TestUTF16ErroresDeLectura(t *testing.T) {
	cuerpo := utf16Bytes("hostname R1\n"+strings.Repeat("x", 300)+"\n", false, true)
	if f, _ := scan(context.Background(), &lectorEIO{b: cuerpo}, "", 1<<20); f.SkippedCode != SkipUnreadable {
		t.Errorf("EIO: %+v", f)
	}
	if f, _ := scan(context.Background(), bytes.NewReader(cuerpo), "", 200); f.SkippedCode != SkipTooBig {
		t.Errorf("tope: %+v", f)
	}
}

// Una firma partida entre dos lecturas de zipCabeceras se cuenta una vez.
func TestZipFirmaEnElBorde(t *testing.T) {
	for _, at := range []int{65532, 65533, 65534, 65535, 131069} {
		b := make([]byte, 200000)
		copy(b[at:], "PK\x01\x02")
		if n := zipCabeceras(context.Background(), bytes.NewReader(b), int64(len(b)), 10); n != 1 {
			t.Errorf("firma en %d: %d", at, n)
		}
	}
}

// Japonés en UTF-16 (kana y kanji con los dos bytes en ASCII) se revisa; una línea ANSI corta agregada al final no.
func TestUTF16JaponesYColaCorta(t *testing.T) {
	d := t.TempDir()
	jp := "ファイル名：おかしいですねここにかいてください。\n" + strings.Repeat("本の", 60) + "\nenable secret 5 " + secreto + "\n"
	os.WriteFile(filepath.Join(d, "jp.txt"), utf16Bytes(jp, false, true), 0o600)
	os.WriteFile(filepath.Join(d, "jpbe.txt"), utf16Bytes(jp, true, true), 0o600)
	os.WriteFile(filepath.Join(d, "cola.txt"), append(utf16Bytes("hostname R1\r\n", false, true), "enable password Cisco123\r\n"...), 0o600)
	got, _ := collect(t, d)
	for _, n := range []string{"jp.txt", "jpbe.txt"} {
		if f := got[n]; f.SkippedCode != "" || len(f.Findings) != 1 || f.Findings[0].Line != 3 {
			t.Errorf("%s: %+v", n, f)
		}
	}
	if f := got["cola.txt"]; f.SkippedCode != SkipBinary {
		t.Errorf("cola: %+v", f)
	}
}
