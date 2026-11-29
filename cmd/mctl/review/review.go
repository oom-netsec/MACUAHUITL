// Package review es `mctl review`: revisa una carpeta, un .zip o un archivo de evidencia antes de mandarlo a TAC e
// imprime qué se tapó y dónde quedó algo a la vista (archivo, línea, columna y regla), nunca el texto.
package review

import (
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/oom-netsec/MACUAHUITL/cmd/mctl/cli"
	v1 "github.com/oom-netsec/MACUAHUITL/gen/macuahuitl/v1"
)

func run(c *cli.Env, args []string) error {
	var asJSON bool
	var platform string
	fs, err := cli.Flags("review", args, func(fs *flag.FlagSet) {
		fs.BoolVar(&asJSON, "json", false, "salida JSON, un evento por línea")
		fs.StringVar(&platform, "platform", "", "plataforma (ios-xe, asa, nx-os…); vacía = la que mask deduzca")
	})
	if err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return cli.Err("mctl.review.usage")
	}
	p, err := filepath.Abs(fs.Arg(0)) // el núcleo no conoce el directorio de trabajo de mctl
	if err != nil {
		return err
	}
	st, err := v1.NewReviewServiceClient(c.Conn).Review(context.Background(), &v1.ReviewRequest{Path: p, Platform: platform})
	if err != nil {
		return err
	}
	var summary bool
	for {
		r, err := st.Recv()
		if err == io.EOF {
			if !summary {
				return cli.Err("mctl.review.no_summary")
			}
			return nil
		}
		if err != nil {
			return err
		}
		summary = summary || r.GetSummary() != nil
		if asJSON {
			b, err := protojson.MarshalOptions{EmitUnpopulated: true}.Marshal(r)
			if err != nil {
				return err
			}
			fmt.Fprintln(c.Out, string(b))
			continue
		}
		render(c.Out, r)
	}
}

func render(w io.Writer, r *v1.ReviewResponse) {
	if s := r.GetSummary(); s != nil {
		fmt.Fprintln(w, cli.T("mctl.review.summary", "files", s.Files, "skipped", s.Skipped, "lines", s.Lines, "rule", s.FindingsRule, "heur", s.FindingsHeuristic))
		return
	}
	f := r.GetFile()
	if f == nil {
		return
	}
	if f.SkippedCode != "" {
		fmt.Fprintln(w, cli.T("mctl.review.skipped", "name", f.Name, "code", f.SkippedCode, "reason", f.Skipped))
		return
	}
	fmt.Fprintln(w, cli.T("mctl.review.file", "name", f.Name, "lines", f.Lines))
	if len(f.Masked) > 0 {
		var l []string
		for k, n := range f.Masked {
			l = append(l, fmt.Sprintf("%s ×%d", k, n))
		}
		sort.Strings(l)
		fmt.Fprintln(w, cli.T("mctl.review.masked", "list", strings.Join(l, ", ")))
	}
	for _, x := range f.Findings {
		conf := cli.T("mctl.review." + x.Confidence)
		if x.Line == 0 {
			fmt.Fprintln(w, cli.T("mctl.review.more", "name", f.Name, "rule", x.Rule, "conf", conf, "n", x.Length))
			continue
		}
		fmt.Fprintln(w, cli.T("mctl.review.finding", "name", f.Name, "line", x.Line, "col", x.Col, "rule", x.Rule, "conf", conf, "length", x.Length))
	}
}

const help = `  review RUTA [--json] [--platform P]
        (revisa una carpeta, un .zip o un archivo de evidencia antes de mandarlo a TAC: qué quedó tapado y dónde hay algo a la vista, por regla o por revisar, con archivo, línea, columna y largo; nunca imprime el texto del archivo; solo lee; --json emite un evento por línea)`

// Area registra el comando de revisión.
func Area() cli.Area {
	return cli.Area{Usage: help, Commands: []cli.Command{{Name: "review", Run: run}}}
}
