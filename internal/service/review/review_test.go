package review

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/prototext"

	v1 "github.com/oom-netsec/MACUAHUITL/gen/macuahuitl/v1"
	"github.com/oom-netsec/MACUAHUITL/internal/i18n"
	"github.com/oom-netsec/MACUAHUITL/internal/i18n/i18ntest"
	"github.com/oom-netsec/MACUAHUITL/internal/service/servicetest"
)

func TestMain(m *testing.M) { i18ntest.Main(m) }

const secreto = "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0"

type fakeStream struct {
	v1.ReviewService_ReviewServer
	ctx    context.Context
	out    []*v1.ReviewResponse
	onSend func(n int)
	fail   error
	header bool // SendHeader: la revisión empezó (la ruta era válida)
}

func (f *fakeStream) Context() context.Context     { return f.ctx }
func (f *fakeStream) SendHeader(metadata.MD) error { f.header = true; return nil }
func (f *fakeStream) Send(r *v1.ReviewResponse) error {
	if f.fail != nil {
		return f.fail
	}
	f.out = append(f.out, r)
	if f.onSend != nil {
		f.onSend(len(f.out))
	}
	return nil
}

func run(t *testing.T, ctx context.Context, path string) (*fakeStream, *servicetest.Deps, error) {
	d := servicetest.New(t)
	st := &fakeStream{ctx: ctx}
	err := (&svc{d: d}).Review(&v1.ReviewRequest{Path: path}, st)
	return st, d, err
}

func carpeta(t *testing.T) string {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "R1"), 0o755)
	os.WriteFile(filepath.Join(d, "R1", "show_run.txt"), []byte("hostname R1\nenable secret 5 "+secreto+"\n"), 0o600)
	os.WriteFile(filepath.Join(d, "tapado.txt"), []byte("enable secret 5 <MASKED:enable-secret>\n"), 0o600)
	return d
}

func TestElSecretoNuncaSale(t *testing.T) {
	st, d, err := run(t, i18n.WithLocale(t.Context(), "es"), carpeta(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(st.out) != 3 {
		t.Fatalf("eventos: %d", len(st.out))
	}
	var todo strings.Builder
	for _, r := range st.out {
		todo.WriteString(prototext.Format(r))
	}
	if strings.Contains(todo.String(), secreto) || strings.Contains(d.AuditText(), secreto) || strings.Contains(d.AuditText(), "show_run") {
		t.Fatal("el secreto o un nombre interno salió")
	}
	f := st.out[0].GetFile()
	if f.Name != "R1/show_run.txt" || len(f.Findings) != 1 {
		t.Fatalf("%v", f)
	}
	x := f.Findings[0]
	if x.Line != 2 || x.Col != 17 || x.Length != int32(len(secreto)) || x.Rule != "enable-secret" || x.Confidence != "rule" || x.RuleText == "" || x.RuleText == "review.rule.enable-secret" {
		t.Fatalf("%v", x)
	}
	if m := st.out[1].GetFile().Masked["enable-secret"]; m != 1 {
		t.Fatal("masked", m)
	}
	s := st.out[2].GetSummary()
	if s == nil || s.Files != 2 || s.FindingsRule != 1 {
		t.Fatalf("%v", s)
	}
	if !strings.Contains(d.AuditText(), "review.run") {
		t.Fatal("sin auditoría")
	}
}

func TestSaltadoTraducido(t *testing.T) {
	p := t.TempDir()
	os.WriteFile(filepath.Join(p, "b.bin"), []byte("a\x00b"), 0o600)
	for loc, want := range map[string]string{"es": "binario", "en": "binary"} {
		st, _, err := run(t, i18n.WithLocale(t.Context(), loc), p)
		if err != nil {
			t.Fatal(err)
		}
		f := st.out[0].GetFile()
		if f.SkippedCode != "review.skip.binary" || !strings.Contains(f.Skipped, want) {
			t.Fatalf("%s: %v", loc, f)
		}
	}
}

func reason(err error) string {
	for _, d := range status.Convert(err).Details() {
		if ei, ok := d.(*errdetails.ErrorInfo); ok {
			return ei.Reason
		}
	}
	return ""
}

func TestErroresDeUso(t *testing.T) {
	for p, want := range map[string]string{"relativa/x": "review.err.not_absolute", filepath.Join(t.TempDir(), "no-existe"): "review.err.not_found"} {
		_, _, err := run(t, t.Context(), p)
		if status.Code(err) != codes.InvalidArgument || reason(err) != want {
			t.Errorf("%s: %v (%s)", p, err, reason(err))
		}
	}
}

func TestCancelacionSinError(t *testing.T) {
	d := t.TempDir()
	for i := 0; i < 5; i++ {
		os.WriteFile(filepath.Join(d, string(rune('a'+i))+".txt"), []byte("x\n"), 0o600)
	}
	ctx, cancel := context.WithCancel(t.Context())
	dep := servicetest.New(t)
	st := &fakeStream{ctx: ctx, onSend: func(n int) {
		if n == 2 {
			cancel()
		}
	}}
	if err := (&svc{d: dep}).Review(&v1.ReviewRequest{Path: d}, st); err != nil {
		t.Fatal(err)
	}
	if len(st.out) >= 6 || st.out[len(st.out)-1].GetSummary() != nil {
		t.Fatalf("no cortó: %d", len(st.out))
	}
}

// un error de Send con el contexto vivo no es una cancelación: se devuelve.
func TestErrorDeEnvioSeDevuelve(t *testing.T) {
	st := &fakeStream{ctx: t.Context(), fail: errors.New("tubería rota")}
	err := (&svc{d: servicetest.New(t)}).Review(&v1.ReviewRequest{Path: carpeta(t)}, st)
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("%v", err)
	}
}

// Los encabezados salen solo con una ruta válida, antes del primer archivo: el puente los espera para rechazar un error
// de uso en vez de darlo por iniciado.
func TestEncabezadosSoloConRutaValida(t *testing.T) {
	s := &svc{d: servicetest.New(t)}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hostname R1\n"), 0o600)
	ok := &fakeStream{ctx: context.Background()}
	if err := s.Review(&v1.ReviewRequest{Path: dir}, ok); err != nil || !ok.header {
		t.Fatalf("ruta válida: err=%v header=%v", err, ok.header)
	}
	mala := &fakeStream{ctx: context.Background()}
	if err := s.Review(&v1.ReviewRequest{Path: filepath.Join(dir, "no-existe")}, mala); err == nil || mala.header {
		t.Fatalf("ruta inválida: err=%v header=%v", err, mala.header)
	}
}
