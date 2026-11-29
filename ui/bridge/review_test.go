package bridge

import (
	"context"
	"os"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	v1 "github.com/oom-netsec/MACUAHUITL/gen/macuahuitl/v1"
	"github.com/oom-netsec/MACUAHUITL/internal/ipc"
	"github.com/oom-netsec/MACUAHUITL/internal/ipc/ipctest"
)

type fakeReview struct {
	v1.UnimplementedReviewServiceServer
}

func (fakeReview) Review(r *v1.ReviewRequest, st v1.ReviewService_ReviewServer) error {
	if r.Path == "/mala" { // error de uso: como el núcleo, antes de los encabezados
		return status.Error(codes.InvalidArgument, "la ruta a revisar no existe")
	}
	st.SendHeader(nil) // el núcleo los manda tras validar la ruta
	st.Send(&v1.ReviewResponse{Event: &v1.ReviewResponse_File{File: &v1.ReviewFile{Name: "R1/show_run.txt", Lines: 3, Masked: map[string]int64{"snmp-community": 1},
		Findings: []*v1.ReviewFinding{{Line: 2, Col: 17, Length: 30, Rule: "enable-secret", RuleText: "contraseña de enable a la vista", Confidence: "rule"}}}}})
	if r.Path == "/cuelga" {
		<-st.Context().Done() // espera a ReviewCancel
		return nil
	}
	st.Send(&v1.ReviewResponse{Event: &v1.ReviewResponse_Summary{Summary: &v1.ReviewSummary{Files: 1, Lines: 3, FindingsRule: 1, Masked: map[string]int64{"snmp-community": 1}}}})
	return nil
}

func TestReviewBridge(t *testing.T) {
	d, _ := os.MkdirTemp("", "brg")
	defer os.RemoveAll(d)
	sock := ipctest.Addr(d)
	l, _ := ipc.Listen(sock)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ipc.Serve(ctx, l, func(r ipc.Registrar) { v1.RegisterReviewServiceServer(r, fakeReview{}) })
	rec := &recorder{}
	b := New(func() (*ipc.ClientConn, error) { return ipc.DialPath(sock) }, rec.emit)
	Start(ctx, b)
	// Un error de uso rechaza la promesa (no llega como review:done con un runId que la UI ya tomó por iniciado).
	if _, err := b.ReviewStart("/mala", ""); err == nil || !strings.Contains(err.Error(), "no existe") {
		t.Fatalf("error de uso: %v", err)
	}
	id, err := b.ReviewStart("/ok", "")
	if err != nil {
		t.Fatal(err)
	}
	rec.waitFor(t, `review:file {"findings":[{"line":2,"col":17,"length":30,"rule":"enable-secret","ruleText":"contraseña de enable a la vista","confidence":"rule"}],"lines":3,"masked":{"snmp-community":1},"name":"R1/show_run.txt","runId":"`+id+`","skipped":"","skippedCode":""}`)
	rec.waitFor(t, `review:summary {"files":1,"findingsHeuristic":0,"findingsRule":1,"lines":3,"masked":{"snmp-community":1},"runId":"`+id+`","skipped":0}`)
	rec.waitFor(t, `review:done {"runId":"`+id+`"}`)

	id, err = b.ReviewStart("/cuelga", "asa")
	if err != nil {
		t.Fatal(err)
	}
	rec.waitFor(t, `review:file {"findings":[{"line":2,"col":17,"length":30,"rule":"enable-secret","ruleText":"contraseña de enable a la vista","confidence":"rule"}],"lines":3,"masked":{"snmp-community":1},"name":"R1/show_run.txt","runId":"`+id+`","skipped":"","skippedCode":""}`)
	if err := b.ReviewCancel(id); err != nil {
		t.Fatal(err)
	}
	rec.waitFor(t, `review:done {"runId":"`+id+`"}`) // cancelar no es error
	if err := b.ReviewCancel(id); err == nil || strings.Contains(err.Error(), "panic") {
		t.Fatalf("segunda cancelación: %v", err)
	}
}
