package review

import (
	"context"
	"strings"
	"testing"
)

const cuerpoSSH = "AAAAB3NzaC1yc2EAAAADAQABAAABgQC7vbqajDhA9cK8mJ2xQ1pLZ0nT5uYwH3sRfGdE4iOo6kX"

// Cada línea es ruido conocido que, sin el filtro, el grupo entropy o keyword marcaría.
var ruido = []string{
	"neighbor 2001:db8:85a3:8d3:1319:8a2e:370:7348 remote-as 65001",
	"ipv6 address fe80::a00:27ff:fe4e:66a1%GigabitEthernet1/0/1",
	"ipv6 nd 2001:0db8:85a3:08d3:1319:8a2e:0370:7348/64",
	"id 123e4567-e89b-12d3-a456-426614174000",
	"System image file is flash:c3560cx-universalk9-mz.152-7.E4.bin",
	"boot system flash:c3560cx-universalk9-mz.152-7.E4",
	"copy tftp://x/c3560cx-universalk9-mz.152-7.E4.tar flash:",
	"image C3560CX-UNIVERSALK9-M running",
	"interface TenGigabitEthernet1/0/12",
	"uplink GigabitEthernet1/0/1.100 up",
	"crypto pki trustpoint TP-self-signed-1234567890",
	"ssh-rsa " + cuerpoSSH + " usuario@host",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNx8Pq3Wz9mJkLd7TrYv2Qe1 u@h",
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl u@h",
	"bucket tokens: 12500",
	"Encrypted key: aes256-cbc",
	"hash 5d41402abc4b2a76b9719d911017c592cb1f5a9e",
	"archivo /var/lib/Some/Very/LongPathName1234567890abcdef",
	"palabra internationalizationlocalization",
	`"password": null`,
	"enable secret 5 <MASKED:enable-secret> y <MASKED:AbCdEfGhIjKlMnOpQrSt1234>",
}

func TestRuidoNoSeMarca(t *testing.T) {
	for _, l := range ruido {
		f, err := scan(context.Background(), strings.NewReader(l+"\n"), "", 1<<20)
		if err != nil || len(f.Findings) != 0 {
			t.Errorf("%q: %+v", l, f.Findings)
		}
	}
}

func TestRuidoCuerpoDeCertificado(t *testing.T) {
	cert := "-----BEGIN CERTIFICATE-----\n" +
		"MIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBaMQswCQYDVQQGEwJJ\n" +
		"RTESMBAGA1UEChMJQmFsdGltb3JlMRMwEQYDVQQLEwpDeWJlclRydXN0MSIwIAYD\n" +
		"-----END CERTIFICATE-----\n"
	f, _ := scan(context.Background(), strings.NewReader(cert), "", 1<<20)
	if len(f.Findings) != 0 {
		t.Fatalf("%+v", f.Findings)
	}
	// el bloque termina en END: lo de después se revisa
	f, _ = scan(context.Background(), strings.NewReader(cert+"serial MIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUF\n"), "", 1<<20)
	if len(f.Findings) != 1 || f.Findings[0].Rule != RuleEntropy {
		t.Fatalf("%+v", f.Findings)
	}
}

func TestVerdaderosPositivosPrimero(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 8; i++ { // ruido de entropía baja (la mínima) al principio
		b.WriteString("serial Zk3Qm9Xr7Tp2Vb5Nc8Lw\n")
		b.WriteString("cfg \"client_secret\": \"Zk3Qm9Xr7Tp2\"\n")
	}
	b.WriteString("x \"api_key\": \"sk-live-4eC39HqLyjWDarjtT1zdp7dcX9Qm2Vb5Nc8LwRfGh\"\n")
	b.WriteString("token xK9mP2vL8qR4wN7zB3cF6hJ1tY5uA0sD8gE2iO4pQ9rW3\n")
	f, err := scan(context.Background(), strings.NewReader(b.String()), "", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var ent, kw []Finding
	for _, x := range f.Findings {
		if x.Rule == RuleEntropy {
			ent = append(ent, x)
		} else if x.Rule == RuleKeyword {
			kw = append(kw, x)
		}
	}
	if len(ent) == 0 || ent[0].Line != 18 {
		t.Fatalf("entropy: %+v", ent)
	}
	if len(kw) == 0 || kw[0].Line != 17 {
		t.Fatalf("keyword: %+v", kw)
	}
}
