# Revisión de la evidencia antes de mandarla a TAC

Estado: plan aprobado por Release (2026-11-28), sin código; entra en su PR de implementación. Backend + Front. Pedido del dueño (2026-11-28).

## Para qué

Antes de adjuntar evidencia a un caso de TAC (la carpeta de un trabajo de Patrol, su `.zip`, una grabación de
terminal o un archivo suelto), el ingeniero quiere saber dos cosas:
- qué se tapó en cada archivo;
- si quedó a la vista algo que parece secreto.

La revisión **nunca muestra el secreto**: solo dónde está (archivo, línea, columna y largo) y por qué regla.

## Hoy

- La evidencia se escribe ya tapada (`internal/mask`, al capturar), con marcadores `<MASKED:tipo>`.
- `mask.Apply` devuelve también la cuenta por tipo.
- Patrol deja la evidencia en `outputs/<trabajo>/`, con `.zip` por ronda o al final (`internal/patrol/zip.go`). La
  terminal graba en `outputs/terminal/`.
- Las reglas de mask mejoran entre versiones. Evidencia capturada con una versión vieja puede tener algo que la versión
  de hoy taparía, y eso es justo lo que la revisión debe encontrar.

## Qué detecta

Por cada archivo:
1. **Tapado:** los marcadores `<MASKED:tipo>` presentes, contados por tipo.
2. **A la vista, por regla:** cada línea pasa por un `mask.Stream` con el estado de verdad (bloques, llaves, la red por
   forma). Si la versión de hoy tapa algo que el archivo tiene a la vista, es un hallazgo de confianza `rule`, con el
   tipo como regla (`enable-secret`, `private-key`, `snmp-community`…) y la columna y el largo del tramo que taparía.
   mask expone para eso una función chica, `(*Stream).LineSpans(raw) []Span{Start, Len, Kind}`: la misma pasada de
   `Line`, que en vez del texto tapado devuelve los tramos (de `diffSpans`, que ya existe) con el tipo de cada
   marcador. Los marcadores que ya estaban en el archivo no cuentan como tramo nuevo.
3. **A la vista, por heurística:** tokens que ninguna regla tapa pero parecen secretos. Son de confianza `heuristic`:
   - entropía alta, 20 caracteres o más, sin ser hex puro, una ruta ni un marcador;
   - `key`, `secret`, `password` o `token` seguidos de un valor, en formatos que mask no conoce (JSON, YAML,
     `clave=valor`).

   Se reportan, pero no se tapan.

No modifica nada: solo lee.

## Contrato (proto `review.proto`, servicio nuevo `ReviewService`)

```proto
service ReviewService {
  // Revisa una carpeta, un .zip o un archivo. Solo lee. Manda un evento por archivo y un resumen al final.
  rpc Review(ReviewRequest) returns (stream ReviewResponse);
}

message ReviewRequest {
  string path = 1;      // ruta absoluta: carpeta, .zip o archivo
  string platform = 2;  // opcional (ios-xe, asa, nx-os…); vacía = la que mask deduzca, como al capturar
}

message ReviewResponse {
  oneof event {
    ReviewFile file = 1;
    ReviewSummary summary = 2;  // último evento
  }
}

message ReviewFile {
  string name = 1;                  // relativa a path; dentro de un zip, «trabajo.zip!/R1/show_run.txt»; saneada para mostrar
  map<string, int64> masked = 2;    // marcadores presentes, por tipo
  repeated ReviewFinding findings = 3;
  int64 lines = 4;
  string skipped = 5;               // vacío si se revisó; si no, el motivo en el idioma de la petición
  string skipped_code = 6;          // clave estable: review.skip.binary, too_big, zip_limit, unreadable
}

message ReviewFinding {
  int64 line = 1;                   // desde 1
  int32 col = 2;                    // columna en runas, desde 1
  int32 length = 3;                 // runas del tramo; el texto nunca viaja
  string rule = 4;                  // tipo de mask (enable-secret…) o heurística (entropy, keyword)
  string rule_text = 5;             // la regla explicada en el idioma de la petición
  string confidence = 6;            // rule o heuristic
}

message ReviewSummary {
  int64 files = 1;
  int64 skipped = 2;
  int64 lines = 3;
  map<string, int64> masked = 4;
  int64 findings_rule = 5;
  int64 findings_heuristic = 6;
}
```

- **Orden por archivo:** primero los `rule`, todos, uno por tramo, hasta 200. Después los `heuristic`.
- **Agrupado de heurísticos:** van agrupados por regla. Cada grupo da las primeras 5 ubicaciones y uno final con
  `rule` igual a la regla, `confidence = "heuristic"`, `line = 0` y la cuenta de los que faltan en `length` («y 37
  más»). En un show tech, los seriales, hashes e IDs no tapan los hallazgos de verdad.
- **Hallazgo `rule="more"`:** pasados 200 hallazgos por regla en un archivo, el último es `rule = "more"`,
  `confidence = "rule"`, `line = 0` y la cuenta de los que faltan en `length`. El resumen (`findings_rule`) suma esa cuenta.
- **Heurísticos:** cada grupo guarda las 5 ubicaciones de mayor entropía (no las primeras) y las ordena de mayor a menor.
- **Errores:** de uso con `InvalidArgument` y `reason_code` (`review.err.not_found`, `review.err.not_absolute`,
  `review.err.not_regular` para una tubería o un dispositivo, `review.err.unreadable` para una carpeta sin permiso),
  igual que los demás servicios. Un error de envío con el cliente aún conectado sale como `Unavailable`; solo el cierre
  del stream por el cliente termina sin error.
- **Cancelación:** se cancela cerrando el stream. Lo ya mandado queda.

## Límites (la evidencia puede venir de afuera)

- Ruta absoluta validada con los helpers de `internal/service` (`AbsPath`). No sigue enlaces fuera de la carpeta
  pedida.
- **Zip:**
  - como mucho 10 000 entradas;
  - 2 GiB descomprimido en total y 256 MiB por entrada;
  - proporción de compresión de 200 o menos;
  - nombres con `..` o absolutos se saltan con `skipped_code`;
  - no se extrae a disco: se lee en memoria por entrada, con tope.
- **Línea larga:** una línea de más de 1 MiB salta el archivo (`review.skip.long_line`); se lee con tope, sin cargarla.
- **Tipos de marcador:** el tipo de un `<MASKED:…>` del archivo solo cuenta si cumple `^[a-z0-9-]{1,40}$` y hay lugar
  (64 tipos por archivo); lo demás suma en el tipo `other`.
- **Cadena de certificados:** `crypto pki certificate chain …` y su hex son públicos y no dan hallazgos.
- **Binarios:** con NUL en los primeros 8 KiB se saltan (`review.skip.binary`).
- **Tamaño:** un archivo de más de 256 MiB se salta (`review.skip.too_big`).
- **Auditoría:** `review.run` registra la ruta, los archivos, los saltados y los hallazgos por confianza, sin nombres de
  archivo internos ni contenido.

## Arquitectura (ADR 0008)

- `internal/review` (dominio): el recorrido de carpeta y zip, la heurística y el uso de `mask.Stream`. Solo importa
  `mask`. noegress no le aplica porque no toca la red.
- `internal/service/review` con `service.Deps`, registrado al final de `internal/core/modules.go`.
- `cmd/mctl/review`: `mctl review RUTA [--json] [--platform P]`. Imprime por archivo lo tapado y los hallazgos
  («R1/show_run.txt:120:9 enable-secret (regla)»), sin texto del archivo.
- `ui/bridge/review.go`: `ReviewStart(path)` emite `review:file` y `review:summary`; `ReviewCancel(runId)`.

## Para Front

- Dónde vive el botón «Revisar antes de mandar a TAC», y cómo se ve: decide Front. Lo natural es en el detalle de un
  trabajo de Patrol, en la terminal (grabaciones) y en un selector de archivo o carpeta.
- La UI recibe solo ubicación y regla.
- «Abrir en la línea» puede abrir el archivo en el visor que ya exista. El núcleo no manda el texto.
- Para el texto de cada regla, `rule_text` ya viene traducido.
- Códigos nuevos de saltado y de tipo: `review.skip.long_line`, `review.err.not_regular` y el tipo de marcador `other`.
- Hallazgo `rule = "more"`: `confidence = "rule"`, `line = 0` y la cuenta de los que faltan en `length`; se muestra como
  «y N más a la vista», igual que el resumen de un grupo heurístico.
- Evento `review:done {runId, error?, errorInfo?}`: llega siempre al final. Sin `error` es que terminó bien o que se
  canceló; si se canceló no hubo `review:summary` antes. Con `error` la revisión quedó incompleta.
- `rule` se muestra como fuga, la más grave primero. `heuristic` se muestra como «revisar», nunca como fuga.

## Pruebas (fallan primero)

- Carpeta con un archivo ya tapado y uno con un `enable secret 5 …` a la vista: masked por tipo, un hallazgo `rule` con
  línea y columna exactas, y el valor no aparece en ningún campo del stream ni de la auditoría (se busca el secreto en
  todo lo emitido).
- Zip con `..`, con una entrada de 300 MiB declarada, con 10 001 entradas y con proporción alta: cada una se salta con
  su código y nada se escribe a disco.
- Un `.pem` de llave privada que la versión de hoy tapa: un hallazgo `private-key`.
- Un token de alta entropía en JSON: un hallazgo `heuristic` sin el valor.
- Un show tech de prueba con 50 seriales y hashes de alta entropía y un secreto real: el `rule` sale primero, y los
  heurísticos salen agrupados en 5 más «y 45 más».
- Binario: se salta. Un archivo de 0 bytes: 0 líneas, sin hallazgos.
- Cancelación a la mitad: termina sin error y sin goroutines colgadas (`-race`).
- `mctl review --json` y el puente con su doble.

## Fuera de alcance

- Tapar y exportar una copia limpia («volver a tapar con las reglas de hoy»). Es natural como paso siguiente, pero
  escribe archivos y pide su propio plan.
- Mandar a TAC: la app no sube nada.

## Entregas

1. Dominio y servicio con mctl.
2. Puente y contrato para Front.
3. UI (Front).

Revisión de Opus en cada una. Este trabajo toca secretos: dos pasadas de revisión.
