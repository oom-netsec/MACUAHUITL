package mask

import (
	"strings"
	"testing"
)

// Dentro de una llave pegada, lo que no es cuerpo PEM pero tampoco la termina no la cierra ni deja ver el cuerpo: un syslog
// pegado en la misma línea a un tramo del cuerpo (llegó sin salto antes o después), el de IOS-XR (facilidad de dos partes)
// y el «% Invalid input» con su «^» que da IOS al pegar la llave fuera de crypto pki import.
func TestSyslogEnLaLineaDelCuerpo(t *testing.T) {
	const (
		ini = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAZq7cuerpo1\n"
		fin = "\nZq7cuerpo2+/AAAA\n-----END RSA PRIVATE KEY-----\nhostname R1\n"
		ios = "*Mar  1 00:00:01.123: %SYS-5-CONFIG_I: Configured from console by vty0"
		xr  = "RP/0/RP0/CPU0:Nov 28 10:00:00.000 UTC: config[65000]: %MGBL-CONFIG-6-DB_COMMIT : Configuration committed by user 'u'"
	)
	for _, c := range []struct{ in, ve string }{
		// Tramo pegado delante y detrás, con «Mar  1» (día de un dígito, doble espacio): la copia normalizada de los espacios
		// repetidos marca un solo tramo de la primera a la última diferencia y tapa la línea entera. Tapa de más: el syslog no
		// se ve, pero tampoco nada del cuerpo («ve» vacío).
		{ini + "Zq7a1" + ios + fin, ""},
		{ini + "Zq7a1MIIEpAIBAAKCAQEAxQ7c" + ios + fin, ""},
		{ini + "Zq7a1" + strings.Replace(ios, "Mar  1", "Mar 11", 1) + fin, "%SYS-5-CONFIG_I"},
		{ini + ios + "Zq7cola" + fin, "%SYS-5-CONFIG_I"},
		{ini + ios + "MIIEpAIBAAKCAQEAZq7cola+/AAAA" + fin, "%SYS-5-CONFIG_I"},
		{ini + "000123: " + ios + "Zq7cola" + fin, "%SYS-5-CONFIG_I"},
		{ini + xr + fin, "%MGBL-CONFIG-6-DB_COMMIT"},
		{ini + "Zq7a1" + xr + "Zq7cola" + fin, "%MGBL-CONFIG-6-DB_COMMIT"},
		{ini + ios + "Zq7cola  " + fin, "%SYS-5-CONFIG_I"},
		{ini + ios + "Zq7cola\t" + fin, "%SYS-5-CONFIG_I"},
		{ini + ios + "Zq7cola\u00a0" + fin, "%SYS-5-CONFIG_I"},
		{ini + ios + "Zq7cola\r\r" + fin, "%SYS-5-CONFIG_I"},
		{ini + ios + "Zq7mid" + strings.Replace(ios, "SYS-5-CONFIG_I", "LINK-3-UPDOWN", 1) + fin, ""},
		{ini + strings.ReplaceAll(ios+"Zq7mid"+strings.Replace(ios, "SYS-5-CONFIG_I", "LINK-3-UPDOWN", 1), "Mar  1", "Mar 11") + fin, "%LINK-3-UPDOWN"},
		{ini + "                    ^\n% Invalid input detected at '^' marker.\n" + fin, "% Invalid input"},
		{ini + "% Invalid input detected at '^' marker.\n" + fin, "% Invalid input"},
	} {
		for _, p := range fuzzPlatforms {
			o, _ := Apply(p, c.in)
			st, s := Stream{Platform: p}, ""
			for _, l := range strings.SplitAfter(c.in, "\n") {
				if y, ok := st.Line(l); ok {
					s += y
				}
			}
			for _, x := range []string{o, s} {
				if strings.Contains(x, "Zq7") || !strings.Contains(x, "hostname R1") || c.ve != "" && !strings.Contains(x, c.ve) {
					t.Errorf("(%s) %q:\n%s", p, c.in, x)
				}
			}
		}
	}
}
