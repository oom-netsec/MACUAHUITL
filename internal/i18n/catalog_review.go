package i18n

// Revisión de la evidencia antes de TAC: errores de uso (review.err.*), motivos de archivo saltado (review.skip.*) y la
// explicación de cada regla (review.rule.*). Una regla de mask sin texto propio usa review.rule.generic.
func init() {
	e := func(es, en string, args ...string) entry { return entry{Es: es, En: en, Args: args} }
	add(map[string]entry{
		"review.err.not_absolute":    e("la ruta a revisar debe ser absoluta", "the path to review must be absolute"),
		"review.err.not_found":       e("la ruta a revisar no existe", "the path to review does not exist"),
		"review.err.unreadable":      e("no se puede leer la ruta a revisar", "the path to review cannot be read"),
		"review.skip.binary":         e("archivo binario: no se revisa", "binary file: not reviewed"),
		"review.skip.too_big":        e("archivo de más de 256 MiB: no se revisa", "file larger than 256 MiB: not reviewed"),
		"review.skip.zip_limit":      e("entrada de zip fuera de los límites (nombre inseguro, demasiadas entradas, tamaño o proporción de compresión): no se revisa", "zip entry outside the limits (unsafe name, too many entries, size or compression ratio): not reviewed"),
		"review.skip.unreadable":     e("no se pudo leer: no se revisa", "could not be read: not reviewed"),
		"review.rule.generic":        e("valor secreto de tipo {rule} que la versión actual taparía", "secret value of type {rule} that the current version would mask", "rule"),
		"review.rule.enable-secret":  e("contraseña de enable a la vista", "enable password in the clear"),
		"review.rule.user-secret":    e("contraseña de un usuario local a la vista", "local user password in the clear"),
		"review.rule.line-password":  e("contraseña de línea (consola, vty) a la vista", "line (console, vty) password in the clear"),
		"review.rule.snmp-community": e("community de SNMP a la vista", "SNMP community in the clear"),
		"review.rule.snmp-user-auth": e("clave de autenticación de un usuario SNMPv3 a la vista", "SNMPv3 user authentication key in the clear"),
		"review.rule.snmp-user-priv": e("clave de privacidad de un usuario SNMPv3 a la vista", "SNMPv3 user privacy key in the clear"),
		"review.rule.tacacs-key":     e("llave de TACACS+ a la vista", "TACACS+ key in the clear"),
		"review.rule.radius-key":     e("llave de RADIUS a la vista", "RADIUS key in the clear"),
		"review.rule.private-key":    e("llave privada a la vista", "private key in the clear"),
		"review.rule.psk":            e("llave precompartida a la vista", "pre-shared key in the clear"),
		"review.rule.ntp-key":        e("llave de autenticación de NTP a la vista", "NTP authentication key in the clear"),
		"review.rule.ospf-key":       e("llave de autenticación de OSPF a la vista", "OSPF authentication key in the clear"),
		"review.rule.bgp-password":   e("contraseña de un vecino BGP a la vista", "BGP neighbor password in the clear"),
		"review.rule.url-password":   e("contraseña dentro de una URL a la vista", "password inside a URL in the clear"),
		"review.rule.token":          e("token a la vista", "token in the clear"),
		"review.rule.more":           e("más valores a la vista por regla en este archivo (la cuenta va en el largo)", "more visible values by rule in this file (the count is in the length)"),
		"review.rule.entropy":        e("texto largo con aspecto de llave o token: revísalo", "long text that looks like a key or token: check it"),
		"review.rule.keyword":        e("valor junto a key, secret, password o token en un formato que mask no conoce: revísalo", "value next to key, secret, password or token in a format mask does not know: check it"),
	})
}

// Salida de `mctl review`.
func init() {
	e := func(es, en string, args ...string) entry { return entry{Es: es, En: en, Args: args} }
	add(map[string]entry{
		"mctl.flag.review.json":     e("salida JSON, un evento por línea", "JSON output, one event per line"),
		"mctl.flag.review.platform": e("plataforma (ios-xe, asa, nx-os…); vacía = la que mask deduzca", "platform (ios-xe, asa, nx-os…); empty = the one mask infers"),
		"mctl.review.usage":         e("uso: mctl review RUTA [--json] [--platform P]", "usage: mctl review PATH [--json] [--platform P]"),
		"mctl.review.file":          e("{name}  {lines} líneas", "{name}  {lines} lines", "name", "lines"),
		"mctl.review.masked":        e("  tapado: {list}", "  masked: {list}", "list"),
		"mctl.review.skipped":       e("{name}  saltado ({code}): {reason}", "{name}  skipped ({code}): {reason}", "name", "code", "reason"),
		"mctl.review.rule":          e("regla", "rule"),
		"mctl.review.heuristic":     e("revisar", "check"),
		"mctl.review.finding":       e("  {name}:{line}:{col} {rule} ({conf}) largo {length}", "  {name}:{line}:{col} {rule} ({conf}) length {length}", "name", "line", "col", "rule", "conf", "length"),
		"mctl.review.more":          e("  {name} {rule} ({conf}): y {n} más", "  {name} {rule} ({conf}): and {n} more", "name", "rule", "conf", "n"),
		"mctl.review.summary":       e("{files} archivos, {skipped} saltados, {lines} líneas; a la vista: {rule} por regla, {heur} por revisar", "{files} files, {skipped} skipped, {lines} lines; in the clear: {rule} by rule, {heur} to check", "files", "skipped", "lines", "rule", "heur"),
	})
}

// Códigos de la revisión agregados después (revisión de la revisión).
func init() {
	e := func(es, en string, args ...string) entry { return entry{Es: es, En: en, Args: args} }
	add(map[string]entry{
		"review.skip.long_line": e("línea de más de 1 MiB: el archivo no se revisa", "line longer than 1 MiB: file not reviewed"),
	})
}

func init() {
	e := func(es, en string, args ...string) entry { return entry{Es: es, En: en, Args: args} }
	add(map[string]entry{
		"mctl.review.no_summary": e("la revisión terminó sin resumen: el resultado está incompleto", "the review ended without a summary: the result is incomplete"),
	})
}

func init() {
	e := func(es, en string, args ...string) entry { return entry{Es: es, En: en, Args: args} }
	add(map[string]entry{
		"review.err.not_regular": e("la ruta a revisar no es una carpeta ni un archivo regular", "the path to review is neither a folder nor a regular file"),
	})
}
