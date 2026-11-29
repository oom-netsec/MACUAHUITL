package mask_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/oom-netsec/MACUAHUITL/internal/mask"
)

// Todo tipo que mask escribe en un marcador está en KnownKind: la revisión antes de TAC cuenta como «other» cualquier
// otro (sería texto del archivo), y un tipo real que faltara se perdería de vista.
func TestKnownKindCubreLoQueMaskEmite(t *testing.T) {
	re := regexp.MustCompile(`<MASKED:([^>]*)>`)
	var entradas []string
	files, _ := filepath.Glob("testdata/fuzz/*/*")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, l := range strings.Split(string(b), "\n") {
			if i := strings.Index(l, "string("); i >= 0 {
				if s, err := strconv.Unquote(strings.TrimSuffix(l[i+len("string("):], ")")); err == nil {
					entradas = append(entradas, s)
				}
			}
		}
	}
	cmds, _ := canalCasos(len(canalPlantillas))
	entradas = append(entradas, cmds...)
	if len(entradas) < 100 {
		t.Fatalf("muy pocas entradas: %d", len(entradas))
	}
	vistos := map[string]bool{}
	for _, e := range entradas {
		for _, p := range []string{"ios", "ios-xe", "nx-os", "asa", "ftd", "aireos", "ise", ""} {
			o, _ := mask.Apply(p, e+"\n")
			c, _ := mask.Command(e)
			for _, m := range re.FindAllStringSubmatch(o+c+mask.Cmd(p, e), -1) {
				if !strings.Contains(e, m[0]) && !mask.KnownKind(m[1]) && !vistos[m[1]] {
					vistos[m[1]] = true
					t.Errorf("tipo %q no está en KnownKind (entrada %q)", m[1], e)
				}
			}
		}
	}
}
