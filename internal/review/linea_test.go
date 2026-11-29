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
	if calls > 2*HeurPerGroup {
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
