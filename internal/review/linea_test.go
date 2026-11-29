package review

import (
	"context"
	"errors"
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
