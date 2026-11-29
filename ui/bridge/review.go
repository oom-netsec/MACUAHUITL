package bridge

import (
	"io"
	"time"

	v1 "github.com/oom-netsec/MACUAHUITL/gen/macuahuitl/v1"
)

// ---- Revisión de la evidencia antes de TAC ----
// El núcleo nunca manda el texto de un secreto: solo dónde está y por qué regla.

// ReviewFindingDTO es un hallazgo: línea (0 = «y N más» de un grupo, con la cuenta en length), columna y largo en runas,
// la regla, su texto traducido y la confianza (rule | heuristic). El resumen de los hallazgos por regla pasados del tope
// de 200 por archivo es rule = "more", confidence = "rule", line = 0 y la cuenta en length.
type ReviewFindingDTO struct {
	Line       int64  `json:"line"`
	Col        int32  `json:"col"`
	Length     int32  `json:"length"`
	Rule       string `json:"rule"`
	RuleText   string `json:"ruleText"`
	Confidence string `json:"confidence"`
}

// ReviewStart revisa una carpeta, un .zip o un archivo (ruta absoluta; platform opcional) y emite review:file {runId, name,
// masked, findings[], lines, skipped, skippedCode} por archivo, review:summary {runId, files, skipped, lines, masked,
// findingsRule, findingsHeuristic} y review:done {runId, error?, errorInfo?} (al final siempre; sin error y sin review:summary si se
// canceló; con error la revisión quedó incompleta). Se corta con ReviewCancel(runId).
func (b *Bridge) ReviewStart(path, platform string) (string, error) {
	c, err := b.client()
	if err != nil {
		return "", wrapErr(err)
	}
	id, ctx, cancel := b.next()
	st, err := v1.NewReviewServiceClient(c).Review(ctx, &v1.ReviewRequest{Path: path, Platform: platform})
	if err == nil {
		// El núcleo manda los encabezados tras validar la ruta; un error de uso (not_found, not_absolute…) llega sin ellos,
		// en el primer Recv: así rechaza la promesa con su reason_code en vez de salir como review:done (como open, bridge.go).
		hc := make(chan error, 1)
		go func() {
			md, herr := st.Header()
			if herr == nil && md == nil {
				_, herr = st.Recv()
			}
			hc <- herr
		}()
		select {
		case err = <-hc:
		case <-time.After(headerWait):
		}
	}
	if err != nil {
		b.finish(id, cancel)
		return "", wrapErr(err)
	}
	go func() {
		defer b.finish(id, cancel)
		for {
			r, err := st.Recv()
			if err != nil {
				ev := map[string]any{"runId": id}
				if ctx.Err() == nil && err != io.EOF {
					ev["error"] = err.Error()
					ev["errorInfo"] = errorInfo(err)
				}
				b.emit("review:done", ev)
				return
			}
			if f := r.GetFile(); f != nil {
				fs := []ReviewFindingDTO{}
				for _, x := range f.Findings {
					fs = append(fs, ReviewFindingDTO{Line: x.Line, Col: x.Col, Length: x.Length, Rule: x.Rule, RuleText: x.RuleText, Confidence: x.Confidence})
				}
				masked := f.Masked
				if masked == nil {
					masked = map[string]int64{}
				}
				b.emit("review:file", map[string]any{"runId": id, "name": f.Name, "masked": masked, "findings": fs, "lines": f.Lines, "skipped": f.Skipped, "skippedCode": f.SkippedCode})
			}
			if s := r.GetSummary(); s != nil {
				masked := s.Masked
				if masked == nil {
					masked = map[string]int64{}
				}
				b.emit("review:summary", map[string]any{"runId": id, "files": s.Files, "skipped": s.Skipped, "lines": s.Lines, "masked": masked,
					"findingsRule": s.FindingsRule, "findingsHeuristic": s.FindingsHeuristic})
			}
		}
	}()
	return id, nil
}

// ReviewCancel corta la revisión: lo ya emitido queda.
func (b *Bridge) ReviewCancel(runID string) error { return b.DiagCancel(runID) }
