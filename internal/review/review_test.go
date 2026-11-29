package review

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secreto = "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0"

func collect(t *testing.T, p string) (map[string]File, Summary) {
	t.Helper()
	got := map[string]File{}
	sum, err := Run(context.Background(), p, "", func(f File) { got[f.Name] = f })
	if err != nil {
		t.Fatal(err)
	}
	return got, sum
}

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCarpetaSecretoALaVista(t *testing.T) {
	d := t.TempDir()
	write(t, d, "R1/show_run.txt", "hostname R1\n!\nenable secret 5 "+secreto+"\n")
	write(t, d, "R2/show_run.txt", "hostname R2\nenable secret 5 <MASKED:enable-secret>\n")
	got, sum := collect(t, d)
	r1 := got["R1/show_run.txt"]
	if len(r1.Findings) != 1 {
		t.Fatalf("R1: %+v", r1)
	}
	f := r1.Findings[0]
	if f.Line != 3 || f.Col != 17 || f.Length != len(secreto) || f.Rule != "enable-secret" || f.Confidence != ConfRule {
		t.Fatalf("hallazgo: %+v", f)
	}
	r2 := got["R2/show_run.txt"]
	if len(r2.Findings) != 0 || r2.Masked["enable-secret"] != 1 || r2.Lines != 2 {
		t.Fatalf("R2: %+v", r2)
	}
	if sum.Files != 2 || sum.FindingsRule != 1 || sum.Masked["enable-secret"] != 1 {
		t.Fatalf("resumen: %+v", sum)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), secreto) {
		t.Fatal("el secreto salió")
	}
}

func TestColumnaEnRunas(t *testing.T) {
	d := t.TempDir()
	write(t, d, "a.txt", "! áé ñ\nenable secret 5 "+secreto+"\n")
	f := collectOne(t, d, "a.txt")
	if f.Findings[0].Col != 17 {
		t.Fatalf("%+v", f.Findings)
	}
	write(t, d, "b.txt", "descripción ñ enable secret 5 "+secreto+"\n")
	if c := collectOne(t, d, "b.txt").Findings[0].Col; c != len([]rune("descripción ñ enable secret 5 "))+1 {
		t.Fatalf("col %d", c)
	}
}

func collectOne(t *testing.T, d, n string) File {
	got, _ := collect(t, d)
	return got[n]
}

func TestLlavePrivada(t *testing.T) {
	d := t.TempDir()
	write(t, d, "k.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n")
	f := collectOne(t, d, "k.pem")
	if len(f.Findings) == 0 || f.Findings[0].Rule != "private-key" {
		t.Fatalf("%+v", f)
	}
}

func TestTokenJSON(t *testing.T) {
	d := t.TempDir()
	tok := "Zm9vYmFyOnN1cGVyc2VjcmV0dG9rZW4xMjM0"
	write(t, d, "c.json", "{\n  \"api_token\": \""+tok+"\"\n}\n")
	f := collectOne(t, d, "c.json")
	if len(f.Findings) != 1 || f.Findings[0].Confidence != ConfHeuristic || f.Findings[0].Rule != RuleKeyword || f.Findings[0].Line != 2 || f.Findings[0].Col != 17 || f.Findings[0].Length != len(tok) {
		t.Fatalf("%+v", f.Findings)
	}
}

func TestShowTechAgrupado(t *testing.T) {
	d := t.TempDir()
	rng := rand.New(rand.NewSource(1))
	const al = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var b strings.Builder
	for i := 0; i < 50; i++ {
		tok := make([]byte, 32)
		for j := range tok {
			tok[j] = al[rng.Intn(len(al))]
		}
		fmt.Fprintf(&b, "serial %s\n", tok)
	}
	b.WriteString("enable secret 5 " + secreto + "\n")
	write(t, d, "tech.txt", b.String())
	f := collectOne(t, d, "tech.txt")
	if f.Findings[0].Confidence != ConfRule {
		t.Fatalf("el rule no va primero: %+v", f.Findings[0])
	}
	h := f.Findings[1:]
	if len(h) != 6 || h[5].Line != 0 || h[5].Length != 45 || h[5].Rule != RuleEntropy {
		t.Fatalf("heurísticos: %+v", h)
	}
	_, sum := collect(t, d)
	if sum.FindingsHeuristic != 50 || sum.FindingsRule != 1 {
		t.Fatalf("%+v", sum)
	}
}

func TestBinarioYVacio(t *testing.T) {
	d := t.TempDir()
	write(t, d, "b.bin", "abc\x00def")
	write(t, d, "v.txt", "")
	got, _ := collect(t, d)
	if got["b.bin"].SkippedCode != SkipBinary {
		t.Fatal(got["b.bin"])
	}
	if v := got["v.txt"]; v.Lines != 0 || len(v.Findings) != 0 || v.SkippedCode != "" {
		t.Fatal(v)
	}
}

func TestTooBigYEnlaces(t *testing.T) {
	d := t.TempDir()
	defer func(o int64) { MaxFileBytes = o }(MaxFileBytes)
	MaxFileBytes = 10
	write(t, d, "g.txt", strings.Repeat("a", 11))
	write(t, d, "ok.txt", strings.Repeat("a", 10))
	enlace := os.Symlink("/etc/passwd", filepath.Join(d, "ln")) == nil // en Windows sin privilegio no hay enlace
	got, _ := collect(t, d)
	if got["g.txt"].SkippedCode != SkipTooBig || got["ok.txt"].SkippedCode != "" || enlace && got["ln"].SkippedCode != SkipUnreadable {
		t.Fatalf("%+v", got)
	}
}

func mkZip(t *testing.T, build func(w *zip.Writer)) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "trabajo.zip")
	f, _ := os.Create(p)
	w := zip.NewWriter(f)
	build(w)
	w.Close()
	f.Close()
	return p
}

func entry(w *zip.Writer, name, body string) {
	x, _ := w.Create(name)
	x.Write([]byte(body))
}

func ls(dir string) []string {
	es, _ := os.ReadDir(dir)
	var n []string
	for _, e := range es {
		n = append(n, e.Name())
	}
	return n
}

func TestZipLimites(t *testing.T) {
	rnd := make([]byte, 4096)
	rand.New(rand.NewSource(2)).Read(rnd)
	p := mkZip(t, func(w *zip.Writer) {
		entry(w, "R1/show_run.txt", "enable secret 5 "+secreto+"\n")
		entry(w, "../fuera.txt", "x")
		entry(w, "/abs.txt", "x")
		entry(w, "alta.txt", strings.Repeat("0", 5<<20)) // proporción enorme
		// 300 MiB declarados: cabecera cruda, sin 300 MiB reales
		h := &zip.FileHeader{Name: "grande.bin", Method: zip.Deflate, CompressedSize64: uint64(len(rnd)), UncompressedSize64: 300 << 20}
		x, _ := w.CreateRaw(h)
		x.Write(rnd)
	})
	dir := filepath.Dir(p)
	antes := ls(dir)
	got, sum := collect(t, p)
	if len(got["trabajo.zip!/R1/show_run.txt"].Findings) != 1 {
		t.Fatalf("%+v", got)
	}
	for n, code := range map[string]string{"trabajo.zip!/../fuera.txt": SkipZipLimit, "trabajo.zip!//abs.txt": SkipZipLimit, "trabajo.zip!/alta.txt": SkipZipLimit, "trabajo.zip!/grande.bin": SkipTooBig} {
		if got[n].SkippedCode != code {
			t.Errorf("%s: %q (quería %s)", n, got[n].SkippedCode, code)
		}
	}
	if sum.Skipped != 4 {
		t.Fatalf("%+v", sum)
	}
	if fmt.Sprint(ls(dir)) != fmt.Sprint(antes) {
		t.Fatal("se escribió a disco")
	}
}

func TestZipDiezMilUna(t *testing.T) {
	p := mkZip(t, func(w *zip.Writer) {
		for i := 0; i < 10001; i++ {
			entry(w, fmt.Sprintf("f%d.txt", i), "x\n")
		}
	})
	dir := filepath.Dir(p)
	antes := ls(dir)
	got, _ := collect(t, p)
	if len(got) != 1 || got["trabajo.zip"].SkippedCode != SkipZipLimit {
		t.Fatalf("%d %+v", len(got), got["trabajo.zip"])
	}
	if fmt.Sprint(ls(dir)) != fmt.Sprint(antes) {
		t.Fatal("se escribió a disco")
	}
}

func TestZipMiente(t *testing.T) {
	// declara 10 bytes pero trae mucho más
	var buf bytes.Buffer
	fw, _ := flate.NewWriter(&buf, 1)
	fw.Write(bytes.Repeat([]byte("ab"), 500))
	fw.Close()
	p := mkZip(t, func(w *zip.Writer) {
		x, _ := w.CreateRaw(&zip.FileHeader{Name: "m.txt", Method: zip.Deflate, CompressedSize64: uint64(buf.Len()), UncompressedSize64: 10})
		x.Write(buf.Bytes())
	})
	got, _ := collect(t, p)
	if c := got["trabajo.zip!/m.txt"].SkippedCode; c != SkipZipLimit && c != SkipUnreadable { // Go corta antes (checksum) o lo corta el tope
		t.Fatalf("%q", c)
	}
}

func TestCancelacion(t *testing.T) {
	d := t.TempDir()
	write(t, d, "a.txt", "x\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, d, "", func(File) {}); err == nil {
		t.Fatal("quería error de contexto")
	}
}

func TestNombreSaneado(t *testing.T) {
	if got := display("a\x1b[31m\u202eb"); strings.ContainsAny(got, "\x1b\u202e") {
		t.Fatal(got)
	}
}

// Más de 200 hallazgos por regla en un archivo: salen los primeros 200 y uno final «more» con la cuenta de los que
// faltan, como dice el contrato (no se pierden sin aviso).
func TestMasDe200HallazgosPorRegla(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 250; i++ {
		b.WriteString("enable secret 5 $1$abcd$Zq7secretoNoVisible\n")
	}
	f, err := scan(context.Background(), strings.NewReader(b.String()), "ios", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var reglas int
	var more *Finding
	for i, x := range f.Findings {
		switch {
		case x.Rule == "more":
			more = &f.Findings[i]
		case x.Confidence == ConfRule:
			reglas++
		}
	}
	if reglas != MaxRuleFinds || more == nil || more.Length != 50 || more.Line != 0 || more.Confidence != ConfRule {
		t.Fatalf("reglas=%d more=%+v", reglas, more)
	}
}
