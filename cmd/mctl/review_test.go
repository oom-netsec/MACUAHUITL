package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const secretoReview = "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0"

func carpetaReview(t *testing.T) string {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "R1"), 0o755)
	os.WriteFile(filepath.Join(d, "R1", "show_run.txt"), []byte("hostname R1\nenable secret 5 "+secretoReview+"\n<MASKED:snmp-community>\n"), 0o600)
	return d
}

func TestReviewTexto(t *testing.T) {
	startCore(t)
	out := must(t, "", "review", carpetaReview(t))
	if !strings.Contains(out, "R1/show_run.txt:2:17 enable-secret (regla)") || !strings.Contains(out, "snmp-community") || strings.Contains(out, secretoReview) {
		t.Fatalf("salida:\n%s", out)
	}
	if !strings.Contains(out, "1 archivos") {
		t.Fatalf("sin resumen:\n%s", out)
	}
}

func TestReviewJSONEnIngles(t *testing.T) {
	startCore(t)
	out := mustRaw(t, "", "review", carpetaReview(t), "--json")
	if !strings.Contains(out, `"enable-secret"`) || !strings.Contains(out, `"summary"`) || strings.Contains(out, secretoReview) {
		t.Fatalf("salida:\n%s", out)
	}
}

func TestReviewUso(t *testing.T) {
	startCore(t)
	if _, err := mctl(t, "", "review"); err == nil {
		t.Fatal("sin ruta debía fallar")
	}
	if _, err := mctl(t, "", "review", "/no/existe/xx"); err == nil {
		t.Fatal("ruta inexistente debía fallar")
	}
}
