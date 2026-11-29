package review

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/oom-netsec/MACUAHUITL/cmd/mctl/cli"
	v1 "github.com/oom-netsec/MACUAHUITL/gen/macuahuitl/v1"
	"github.com/oom-netsec/MACUAHUITL/internal/ipc"
	"github.com/oom-netsec/MACUAHUITL/internal/ipc/ipctest"
)

type sinResumen struct {
	v1.UnimplementedReviewServiceServer
	conResumen bool
}

func (s sinResumen) Review(_ *v1.ReviewRequest, st v1.ReviewService_ReviewServer) error {
	st.Send(&v1.ReviewResponse{Event: &v1.ReviewResponse_File{File: &v1.ReviewFile{Name: "a.txt", Lines: 1}}})
	if s.conResumen {
		return st.Send(&v1.ReviewResponse{Event: &v1.ReviewResponse_Summary{Summary: &v1.ReviewSummary{Files: 1}}})
	}
	return nil
}

func corre(t *testing.T, srv sinResumen) error {
	d, _ := os.MkdirTemp("", "md")
	defer os.RemoveAll(d)
	sock := ipctest.Addr(d)
	l, err := ipc.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ipc.Serve(ctx, l, func(r ipc.Registrar) { v1.RegisterReviewServiceServer(r, srv) })
	conn, err := ipc.DialPath(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var out bytes.Buffer
	return run(&cli.Env{Out: &out, Conn: conn}, []string{d})
}

func TestStreamSinResumenFalla(t *testing.T) {
	if err := corre(t, sinResumen{}); err == nil {
		t.Fatal("quería error: el stream terminó sin resumen")
	}
	if err := corre(t, sinResumen{conResumen: true}); err != nil {
		t.Fatal(err)
	}
}
