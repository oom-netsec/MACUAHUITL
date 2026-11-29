// Package review es el servicio de revisión de la evidencia antes de mandarla a TAC: recorre una carpeta, un .zip o un
// archivo con internal/review y manda por stream un evento por archivo y un resumen. Solo lee; el texto de un secreto
// nunca viaja ni se audita, solo su ubicación y la regla.
package review

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"google.golang.org/grpc/codes"

	v1 "github.com/oom-netsec/MACUAHUITL/gen/macuahuitl/v1"
	"github.com/oom-netsec/MACUAHUITL/internal/i18n"
	"github.com/oom-netsec/MACUAHUITL/internal/ipc"
	rv "github.com/oom-netsec/MACUAHUITL/internal/review"
	"github.com/oom-netsec/MACUAHUITL/internal/service"
)

type svc struct {
	v1.UnimplementedReviewServiceServer
	d service.Deps
}

func (s *svc) Review(r *v1.ReviewRequest, st v1.ReviewService_ReviewServer) error {
	s.d.MarkActive()
	ctx, cancel := context.WithCancel(st.Context())
	defer cancel()
	p, err := service.AbsPathReason(ctx, r.Path, "review.err.not_absolute")
	if err != nil {
		return err
	}
	if code := checkRoot(&p); code != "" {
		return service.Err(ctx, codes.InvalidArgument, code, nil)
	}
	// La ruta es válida: los encabezados le dicen al puente que la revisión empezó (un error de uso llega sin ellos).
	if err := st.SendHeader(nil); err != nil {
		return nil // el cliente ya cerró
	}
	var sendErr error
	sum, err := rv.Run(ctx, p, r.Platform, func(f rv.File) {
		if sendErr != nil {
			return
		}
		if sendErr = st.Send(&v1.ReviewResponse{Event: &v1.ReviewResponse_File{File: fileMsg(ctx, f)}}); sendErr != nil {
			cancel()
		}
	})
	s.d.Audit("review.run", p, fmt.Sprintf("files=%d skipped=%d lines=%d findings_rule=%d findings_heuristic=%d",
		sum.Files, sum.Skipped, sum.Lines, sum.FindingsRule, sum.FindingsHeuristic))
	if st.Context().Err() != nil { // el cliente cerró el stream: termina sin error
		return nil
	}
	if sendErr != nil { // el envío falló con el cliente aún ahí: no es una cancelación
		return service.ErrFrom(ctx, codes.Unavailable, sendErr)
	}
	if err != nil {
		return service.ErrFrom(ctx, codes.Internal, err)
	}
	return st.Send(&v1.ReviewResponse{Event: &v1.ReviewResponse_Summary{Summary: &v1.ReviewSummary{
		Files: sum.Files, Skipped: sum.Skipped, Lines: sum.Lines, Masked: sum.Masked,
		FindingsRule: sum.FindingsRule, FindingsHeuristic: sum.FindingsHeuristic}}})
}

// checkRoot resuelve los enlaces de la ruta pedida y rechaza, sin abrir nada, lo que no es carpeta ni archivo regular
// (una tubería bloquearía la lectura) o una carpeta que no se puede listar. Devuelve el código de error o "".
func checkRoot(p *string) string {
	r, err := filepath.EvalSymlinks(*p)
	if err != nil {
		return rootCode(err)
	}
	*p = r
	st, err := os.Stat(r)
	if err != nil {
		return rootCode(err)
	}
	if !st.IsDir() {
		if !st.Mode().IsRegular() {
			return "review.err.not_regular"
		}
		return ""
	}
	d, err := os.Open(r)
	if err != nil {
		return rootCode(err)
	}
	defer d.Close()
	if _, err := d.Readdirnames(1); err != nil && !errors.Is(err, io.EOF) {
		return rootCode(err)
	}
	return ""
}

func rootCode(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "review.err.not_found"
	}
	return "review.err.unreadable"
}

func fileMsg(ctx context.Context, f rv.File) *v1.ReviewFile {
	m := &v1.ReviewFile{Name: f.Name, Masked: f.Masked, Lines: f.Lines, SkippedCode: f.SkippedCode}
	if f.SkippedCode != "" {
		m.Skipped = i18n.T(ctx, f.SkippedCode, nil)
	}
	for _, x := range f.Findings {
		m.Findings = append(m.Findings, &v1.ReviewFinding{Line: x.Line, Col: int32(x.Col), Length: int32(x.Length),
			Rule: x.Rule, RuleText: ruleText(ctx, x.Rule), Confidence: x.Confidence})
	}
	return m
}

// ruleText explica la regla; una regla de mask sin texto propio usa el genérico.
func ruleText(ctx context.Context, rule string) string {
	code := "review.rule." + rule
	if t := i18n.T(ctx, code, nil); t != code {
		return t
	}
	return i18n.T(ctx, "review.rule.generic", i18n.A("rule", rule))
}

// Module registra el servicio Review.
type Module struct{}

func (Module) Register(r ipc.Registrar, d service.Deps) {
	v1.RegisterReviewServiceServer(r, &svc{d: d})
}
