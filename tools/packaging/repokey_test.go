package packaging

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// repo-key.sh en modo prueba: genera la llave del repo dnf/apt en un GNUPGHOME temporal, escribe solo la pública y el
// certificado de revocación (0600), no deja material privado en ningún archivo ni el temporal en disco, y no llama a gh.
func TestRepoKeyModoPrueba(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("script de bash para Linux")
	}
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("sin gpg")
	}
	home, tmp, out := t.TempDir(), t.TempDir(), t.TempDir()
	pub := filepath.Join(out, "macuahuitl.asc")
	cmd := exec.Command("bash", filepath.Join(repoRoot(), "tools", "packaging", "repo-key.sh"), "--prueba")
	cmd.Env = append(os.Environ(), "HOME="+home, "TMPDIR="+tmp, "REPO_KEY_PUB="+pub, "GNUPGHOME=")
	o, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, o)
	}
	fpr := regexp.MustCompile(`\b[0-9A-F]{40}\b`).FindString(string(o))
	if fpr == "" || strings.Contains(string(o), "PRIVATE KEY") {
		t.Fatalf("salida:\n%s", o)
	}
	b, err := os.ReadFile(pub)
	if err != nil || !strings.HasPrefix(string(b), "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		t.Fatalf("pública: %v\n%s", err, b)
	}
	// RSA 4096, solo firma, con caducidad.
	show := run(t, out, []string{"GNUPGHOME=" + t.TempDir()}, "gpg", "--batch", "--with-colons", "--show-keys", pub)
	var pubLine []string
	for _, l := range strings.Split(show, "\n") {
		if strings.HasPrefix(l, "pub:") {
			pubLine = strings.Split(l, ":")
		}
	}
	if len(pubLine) < 12 || pubLine[2] != "4096" || pubLine[3] != "1" || pubLine[6] == "" || !strings.Contains(pubLine[11], "s") {
		t.Fatalf("pub: %v", pubLine)
	}
	rev := filepath.Join(home, "macuahuitl-repo-revocacion-"+fpr+".asc")
	fi, err := os.Stat(rev)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("revocación: %v %v", err, fi)
	}
	if !strings.Contains(string(o), rev) {
		t.Errorf("la salida no dice dónde quedó la revocación:\n%s", o)
	}
	for _, d := range []string{home, out} {
		filepath.Walk(d, func(p string, i os.FileInfo, _ error) error {
			if i != nil && !i.IsDir() {
				if c, _ := os.ReadFile(p); strings.Contains(string(c), "PRIVATE KEY") {
					t.Errorf("material privado en %s", p)
				}
			}
			return nil
		})
	}
	if ents, _ := os.ReadDir(tmp); len(ents) != 0 {
		t.Errorf("el temporal quedó en disco: %v", ents)
	}
}

// Nunca la carpeta de la llave de firma de los .mpack: si GNUPGHOME, HOME o la salida apuntan ahí, el script se niega
// sin tocar nada.
func TestRepoKeyNoTocaLaFirmaDeLosPaquetes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("script de bash para Linux")
	}
	falsa := filepath.Join(t.TempDir(), ".config", "macuahuitl-firma")
	for _, env := range [][]string{{"GNUPGHOME=" + falsa}, {"REPO_KEY_PUB=" + filepath.Join(falsa, "x.asc")}} {
		cmd := exec.Command("bash", filepath.Join(repoRoot(), "tools", "packaging", "repo-key.sh"), "--prueba")
		cmd.Env = append(append(os.Environ(), "HOME="+t.TempDir(), "TMPDIR="+t.TempDir()), env...)
		if o, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(o), "macuahuitl-firma") {
			t.Errorf("%v: no se negó (%v):\n%s", env, err, o)
		}
		if _, err := os.Stat(falsa); err == nil {
			t.Errorf("%v: creó %s", env, falsa)
		}
	}
}

// Los archivos para el usuario exigen la firma: dnf la de cada paquete y la de los metadatos, apt el Release firmado
// con la llave del repo; todo por https.
func TestArchivosDelRepoExigenFirma(t *testing.T) {
	leer := func(n string) string {
		b, err := os.ReadFile(filepath.Join(repoRoot(), "deploy", "repo", n))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	r := leer("macuahuitl.repo")
	for _, w := range []string{"\ngpgcheck=1\n", "\nrepo_gpgcheck=1\n", "\nbaseurl=https://oom-netsec.github.io/MACUAHUITL/rpm/\n", "\ngpgkey=https://oom-netsec.github.io/MACUAHUITL/macuahuitl.asc\n"} {
		if !strings.Contains(r, w) {
			t.Errorf(".repo sin %q", strings.TrimSpace(w))
		}
	}
	if strings.Contains(r, "http://") || strings.Contains(r, "gpgcheck=0") {
		t.Error(".repo sin firma o sin https")
	}
	s := leer("macuahuitl.sources")
	for _, w := range []string{"\nURIs: https://oom-netsec.github.io/MACUAHUITL/apt/\n", "\nSigned-By: /usr/share/keyrings/macuahuitl.gpg\n"} {
		if !strings.Contains(s, w) {
			t.Errorf(".sources sin %q", strings.TrimSpace(w))
		}
	}
	if strings.Contains(s, "trusted") || strings.Contains(s, "http://") {
		t.Error(".sources sin firma o sin https")
	}
}
