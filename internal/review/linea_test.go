package review

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestLineaGigante(t *testing.T) {
	f, err := scan(context.Background(), strings.NewReader(strings.Repeat("a", 4<<20)), "", 1<<30)
	if err != nil || f.SkippedCode != SkipLongLine {
		t.Fatalf("%v %+v", err, f.SkippedCode)
	}
	// justo el tope se revisa
	f, err = scan(context.Background(), strings.NewReader(strings.Repeat("a", MaxLineBytes-1)+"\n"), "", 1<<30)
	if err != nil || f.SkippedCode != "" {
		t.Fatalf("%v %+v", err, f.SkippedCode)
	}
}

// Una línea de 900 KiB de tokens mezclados: la columna solo se calcula para lo que se guarda, no para cada token.
func TestLineaLargaNoEsCuadratica(t *testing.T) {
	var calls int
	colHook = func() { calls++ }
	defer func() { colHook = nil }()
	tok := "Zk3Qm9Xr7Tp2Vb5Nc8Lw"
	body := strings.Repeat(tok+" ", (900<<10)/(len(tok)+1)) + "\n"
	f, err := scan(context.Background(), strings.NewReader(body), "", 1<<30)
	if err != nil || f.SkippedCode != "" {
		t.Fatalf("%v %+v", err, f.SkippedCode)
	}
	if calls != HeurPerGroup { // una por ubicación guardada: ni de más (cuadrático) ni de menos (sin columna)
		t.Fatalf("col se calculó %d veces", calls)
	}
	last := f.Findings[len(f.Findings)-1]
	if last.Line != 0 || last.Length < 1000 {
		t.Fatalf("%+v", last)
	}
}

type ctxCuenta struct {
	context.Context
	n, tras int
}

func (c *ctxCuenta) Err() error {
	c.n++
	if c.n > c.tras {
		return context.Canceled
	}
	return nil
}

func TestCancelaALaMitadDeUnArchivoGrande(t *testing.T) {
	c := &ctxCuenta{Context: context.Background(), tras: 10}
	_, err := scan(c, strings.NewReader(strings.Repeat("hostname R1\n", 5000)), "", 1<<30)
	if !errors.Is(err, context.Canceled) || c.n > 12 {
		t.Fatalf("%v tras %d consultas", err, c.n)
	}
}

func TestTiposDeMarcadorSaneados(t *testing.T) {
	evil := "<MASKED:Hunter2 \x1b]52;c;ZXZpbA==\a>\n"
	f, err := scan(context.Background(), strings.NewReader(evil), "", 1<<30)
	if err != nil || len(f.Masked) != 1 || f.Masked["other"] != 1 {
		t.Fatalf("%v %+v", err, f.Masked)
	}
	if strings.Contains(fmt.Sprintf("%+v", f), "Hunter2") {
		t.Fatal("el texto del archivo salió")
	}
}

func TestTiposDeMarcadorAcotados(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 100000; i++ {
		fmt.Fprintf(&b, "<MASKED:t%d>\n", i)
	}
	f, err := scan(context.Background(), strings.NewReader(b.String()), "", 1<<30)
	if err != nil || len(f.Masked) > MaxMaskedKinds+1 || f.Masked["other"] == 0 {
		t.Fatalf("%v %d", err, len(f.Masked))
	}
}

func TestResumenSumaElMore(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 250; i++ {
		b.WriteString("enable secret 5 $1$abcd$Zq7secretoNoVisible\n")
	}
	f, err := scan(context.Background(), strings.NewReader(b.String()), "ios", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var s Summary
	s.Add(f)
	if s.FindingsRule != 250 {
		t.Fatalf("%d", s.FindingsRule)
	}
}

const cadena = `crypto pki certificate chain TP-self-signed-1234567890
 certificate self-signed 01
  3082032A 30820212 A0030201 02020101 300D0609 2A864886 F70D0101 05050030
  31312F30 2D060355 04031326 494F532D 53656C66 2D536967 6E65642D 43657274

  A0A1B2C3 D4E5F607 18293A4B 5C6D7E8F 9A0B1C2D 3E4F5061 7283940A B1C2D3E4
  	quit
!
hostname R1
`

func TestCadenaDeCertificadosEsPublica(t *testing.T) {
	f, err := scan(context.Background(), strings.NewReader(cadena), "ios-xe", 1<<20)
	if err != nil || len(f.Findings) != 0 {
		t.Fatalf("%v %+v", err, f.Findings)
	}
	// una llave privada a la vista sigue saliendo
	f, _ = scan(context.Background(), strings.NewReader(cadena+"-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n"), "ios-xe", 1<<20)
	if len(f.Findings) == 0 || f.Findings[0].Rule != "private-key" {
		t.Fatalf("%+v", f.Findings)
	}
}

func TestZipDiezMilExactas(t *testing.T) {
	p := mkZip(t, func(w *zip.Writer) {
		for i := 0; i < MaxZipEntries; i++ {
			entry(w, fmt.Sprintf("f%d.txt", i), "x\n")
		}
	})
	got, sum := collect(t, p)
	if len(got) != MaxZipEntries || sum.Skipped != 0 {
		t.Fatalf("%d archivos, %d saltados", len(got), sum.Skipped)
	}
}

func heurDe(t *testing.T, txt string) []Finding {
	t.Helper()
	f, err := scan(context.Background(), strings.NewReader(txt), "", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var out []Finding
	for _, x := range f.Findings {
		if x.Confidence == ConfHeuristic {
			out = append(out, x)
		}
	}
	return out
}

// Entradas que sí llegan al umbral de entropía (las de las pruebas de ruido quedaban por debajo): cada filtro se ve.
func TestRuidoQueLlegaAlUmbral(t *testing.T) {
	for _, l := range []string{"id 01234567-89ab-cdef-0123-456789abcdef", "uplink TwentyFiveGigE1/0/48.4093 up",
		"hash 0123456789abcdef0123456789abcdef", "palabra thequickbrownfxjumpsvlazydg", "bucket tokens: 1250.75"} {
		if h := heurDe(t, l+"\n"); len(h) != 0 {
			t.Errorf("%q: %+v", l, h)
		}
	}
	// A igual entropía, el orden es el de aparición: líneas 1 a 5 y uno «y 1 más».
	h := heurDe(t, strings.Repeat("serial Zk3Qm9Xr7Tp2Vb5Nc8Lw\n", 6))
	if len(h) != HeurPerGroup+1 || h[HeurPerGroup].Line != 0 || h[HeurPerGroup].Length != 1 {
		t.Fatalf("%+v", h)
	}
	for i := 0; i < HeurPerGroup; i++ {
		if h[i].Line != int64(i+1) {
			t.Fatalf("orden: %+v", h)
		}
	}
	// Dos hallazgos en la misma línea, con multibyte delante: columnas exactas en runas.
	var cols []int
	for _, x := range heurDe(t, "ñ \"api_key\": \"Zk3Qm9Xr7Tp2Vb5Nc8LwRf\" é \"db_password\": \"Pq8Lm2Xv9Rt4Wz7Bn3Kc\"\n") {
		if x.Rule == "keyword" && x.Line == 1 {
			cols = append(cols, x.Col)
		}
	}
	if len(cols) != 2 || cols[0] != 15 || cols[1] != 57 {
		t.Fatalf("columnas %v", cols)
	}
}

// Un tipo que mask emite cuenta con su nombre cada vez; los que mask no emite (texto del archivo) van todos a «other».
func TestTipoVistoSigueContando(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxMaskedKinds+5; i++ {
		fmt.Fprintf(&b, "x <MASKED:t%d>\n", i)
	}
	b.WriteString("x <MASKED:enable-secret>\nx <MASKED:enable-secret>\n")
	f, err := scan(context.Background(), strings.NewReader(b.String()), "", 1<<20)
	if err != nil || f.Masked["enable-secret"] != 2 || f.Masked["other"] != int64(MaxMaskedKinds+5) || len(f.Masked) != 2 {
		t.Fatalf("%v %v", err, f.Masked)
	}
}

// Re-revisión: un marcador que mask no emite (<MASKED:cisco123secreto>) no sale con su nombre (sería texto del archivo),
// la heurística no se salta lo que va dentro de un marcador falso, y un archivo separado solo con «\r» se revisa por
// líneas.
func TestMarcadorFalsoYRetornoDeCarro(t *testing.T) {
	f, err := scan(context.Background(), strings.NewReader("x <MASKED:cisco123secreto>\nx <MASKED:enable-secret>\n"), "", 1<<20)
	if err != nil || f.Masked["cisco123secreto"] != 0 || f.Masked["other"] != 1 || f.Masked["enable-secret"] != 1 {
		t.Fatalf("%v %v", err, f.Masked)
	}
	if h := heurDe(t, "api_key=\"<MASKED:x Zk3Qm9Xr7Tp2Vb5Nc8LwQ9>\"\n"); len(h) == 0 {
		t.Error("lo de dentro de un marcador falso no se revisó")
	}
	g, err := scan(context.Background(), strings.NewReader("hostname R1\rsnmp-server community Publ1cStr0ng RO\r"), "ios", 1<<20)
	if err != nil || len(g.Findings) == 0 || g.Findings[0].Rule != "snmp-community" || g.Findings[0].Line != 2 {
		t.Fatalf("%v %+v", err, g.Findings)
	}
}

// El resumen también acota los tipos (muchos archivos con 64 tipos cada uno no pasan del tope).
func TestResumenAcotaTipos(t *testing.T) {
	var s Summary
	for i := 0; i < 200; i++ {
		s.Add(File{Masked: map[string]int64{fmt.Sprintf("t%d", i): 1}})
	}
	if len(s.Masked) > MaxMaskedKinds+1 {
		t.Fatalf("%d tipos en el resumen", len(s.Masked))
	}
}
