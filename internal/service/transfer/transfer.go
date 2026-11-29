// Package transfer es el servicio de transferencias (fase 22a): servidores temporales de
// archivos (TFTP, FTP, SCP, SFTP y HTTP) y clientes (get y put) con la credencial de la
// bóveda. Toda escucha es temporal, en IP explícita y, por omisión, en el puerto estándar (tftp 69, ftp 21, scp/sftp 22, http 80); toda salida pasa por el
// EgressGuard con Revoke al terminar; todo queda auditado.
//
// No hace: ejecutar nada con privilegios (si el kernel niega un puerto bajo, el error
// explica el sysctl que corre el usuario) ni escribir fuera de la carpeta que el usuario eligió.
package transfer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"

	v1 "github.com/oom-netsec/MACUAHUITL/gen/macuahuitl/v1"
	"github.com/oom-netsec/MACUAHUITL/internal/diag/fileserve"
	"github.com/oom-netsec/MACUAHUITL/internal/i18n"
	"github.com/oom-netsec/MACUAHUITL/internal/ipc"
	"github.com/oom-netsec/MACUAHUITL/internal/service"
)

const (
	maxServers      = 4
	maxClients      = 4
	defaultServeFor = 30 * time.Minute
	maxServeFor     = 24 * time.Hour
	maxNamesShown   = 50
	closeWait       = 10 * time.Second
)

// Puertos estándar por omisión (ADR 0004, enmienda 2026-11-16): un upgrade de IOS no usa puertos propios. Si el
// kernel no deja abrirlos, el error del bind dice la orden de sysctl.
var defaultPort = map[string]uint16{"tftp": 69, "ftp": 21, "ssh": 22, "scp": 22, "sftp": 22, "http": 80}

type server struct {
	id, proto, listening string
	sub                  string // ssh: scp o sftp si se abrió solo ese; vacío = los dos
	started, expires     time.Time
	write                bool
	recvDir, fromDir     string
	transfers, rejected  atomic.Int64
	cancel               context.CancelFunc
	reg                  *service.SessionServer // sesiones y rechazos en vivo (fase 45b); nil-safe
}

type svc struct {
	v1.UnimplementedTransferServiceServer
	d       service.Deps
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	servers map[string]*server
	clients atomic.Int32
}

func newSvc(d service.Deps) *svc {
	ctx, cancel := context.WithCancel(context.Background())
	return &svc{d: d, ctx: ctx, cancel: cancel, servers: map[string]*server{}}
}

// close detiene los servidores y espera a que cierren y auditen. El núcleo lo llama antes de cerrar la base.
func (s *svc) close() {
	s.cancel()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(closeWait):
	}
}

// receiveDir crea la carpeta de recepción por omisión: outputs/recibidos/<sello>-<id>/.
func (s *svc) receiveDir(ctx context.Context, id string) (string, error) {
	dir := filepath.Join(s.d.Outputs(), "recibidos", s.d.Now().Format("20060102-150405")+"-"+id[len(id)-6:])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", service.Err(ctx, codes.Internal, "transfer.svc.recv_dir", i18n.A("error", err.Error()))
	}
	return dir, nil
}

// afterStart es un gancho de pruebas: corre en la transferencia justo después de abrir su sesión en vivo (nil en
// producción). Una prueba lo usa para que la transferencia espere hasta que vio la sesión activa.
var afterStart func()

// bad es el error de uso de la petición: el código del catálogo (transfer.svc.*) y sus argumentos.
func bad(ctx context.Context, key string, kv ...any) error {
	return service.Err(ctx, codes.InvalidArgument, key, i18n.A(kv...))
}

// listenAddr completa el puerto estándar por omisión cuando solo llega la IP.
func listenAddr(ctx context.Context, proto, listen string) (string, error) {
	port, ok := defaultPort[proto]
	if !ok {
		return "", bad(ctx, "transfer.svc.bad_proto", "proto", proto)
	}
	if ip, err := netip.ParseAddr(strings.Trim(listen, "[]")); err == nil {
		return netip.AddrPortFrom(ip, port).String(), nil
	}
	return listen, nil
}

func (s *svc) StartServer(r *v1.StartServerRequest, st v1.TransferService_StartServerServer) error {
	s.d.MarkActive()
	ctx := st.Context()
	addr, err := listenAddr(ctx, r.Protocol, r.Listen)
	if err != nil {
		return err
	}
	var allow []netip.Addr
	for _, a := range r.Allow {
		ip, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil {
			return bad(ctx, "transfer.svc.bad_origin", "ip", a)
		}
		allow = append(allow, ip)
	}
	id := service.NewID()
	cfg := fileserve.Config{Addr: addr, Proto: r.Protocol, AllowAny: r.AllowAny, Files: r.Files, FromDir: r.FromDir,
		Write: r.Write, RecvDir: r.RecvDir, DenyDirs: s.d.DenyDirs(), MaxFile: r.MaxFileBytes, MaxTotal: r.MaxTotalBytes, Allow: allow,
		Legacy: r.LegacySsh, Now: s.d.Now, PassivePorts: [2]uint16{uint16(r.PassivePortMin), uint16(r.PassivePortMax)}}
	if r.PassivePortMin > 65535 || r.PassivePortMax > 65535 || r.PassivePortMin > r.PassivePortMax {
		return bad(ctx, "transfer.svc.passive")
	}
	if r.Write && r.RecvDir == "" {
		if cfg.RecvDir, err = s.receiveDir(ctx, id); err != nil {
			return err
		}
	}
	if err := fileserve.Check(cfg); err != nil {
		return service.ErrFrom(ctx, codes.InvalidArgument, err)
	}
	if s.ctx.Err() != nil {
		return service.Err(ctx, codes.Unavailable, "transfer.svc.closing", nil)
	}
	s.mu.Lock()
	if len(s.servers) >= maxServers {
		s.mu.Unlock()
		return service.Err(ctx, codes.ResourceExhausted, "transfer.svc.max_servers", i18n.A("max", maxServers))
	}
	dur := defaultServeFor
	if r.DurationSeconds > 0 {
		dur = min(time.Duration(r.DurationSeconds)*time.Second, maxServeFor)
	}
	sctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()
	proto, sub := service.SSHProto(r.Protocol)
	now := s.d.Now()
	srv := &server{id: id, proto: proto, sub: sub, started: now, expires: now.Add(dur), write: r.Write, cancel: cancel, reg: s.d.TransferSessions().Open(id)}
	s.servers[id] = srv
	s.mu.Unlock()
	s.wg.Add(1)
	defer s.wg.Done()
	defer func() { s.mu.Lock(); delete(s.servers, id); s.mu.Unlock() }()
	go func() { // cierre del núcleo → termina este servidor
		select {
		case <-s.ctx.Done():
			cancel()
		case <-sctx.Done():
		}
	}()

	k := newSink(st.Send)
	loc := i18n.Locale(ctx)
	cfg.OnStart = func(l *fileserve.Live) {
		srv.reg.Start(l)
		if afterStart != nil {
			afterStart()
		}
	}
	cfg.OnTransfer = func(t fileserve.Transfer) { k.onTransfer(s.d.Audit, srv, t, loc) }
	cfg.OnRepeats = func(x fileserve.Repeats) { auditRepeats(s.d.Audit, id, x) }
	cfg.OnReady = func(rd fileserve.Ready) {
		from, recv := fileserve.Folders(cfg)
		s.mu.Lock()
		srv.listening, srv.fromDir, srv.recvDir = rd.Addr, from, recv
		s.mu.Unlock()
		names := fileserve.Names(cfg)
		if len(names) > maxNamesShown {
			names = names[:maxNamesShown]
		}
		// Ni la contraseña ni la llave privada se auditan: solo qué se abrió, dónde y con qué reglas.
		s.d.Audit("transfer.serve.open", rd.Addr, fmt.Sprintf("server=%s proto=%s%s read_from=%q files=%q write=%t receive_into=%q origins=%v all=%t duration=%s legacy_ssh=%t limits=%d/%d",
			id, proto, subAudit(sub), from, r.Files, r.Write, recv, r.Allow, r.AllowAny, dur, cfg.Legacy && proto == "ssh", cfg.MaxFile, cfg.MaxTotal))
		hint, ws := fileserve.ServerHintWarnings(loc, cfg, rd, names)
		k.events <- &v1.StartServerResponse{Event: &v1.StartServerResponse_Ready{Ready: &v1.ServerReady{
			ServerId: id, Protocol: proto, Subprotocol: sub, Expires: srv.expires.UnixMilli(), Listening: rd.Addr, Hint: hint,
			User: rd.User, Password: rd.Pass, Fingerprints: rd.Fingerprints, RecvDir: recv, FromDir: from, Files: names, Warnings: warnings(ws)}}}
	}
	err = fileserve.Serve(sctx, cfg)
	// Cierre de seguridad: lo que siga activo al volver Serve falló por el cierre; se audita como cualquier otra.
	s.closeSessions(k, srv, loc)
	s.mu.Lock()
	listening := srv.listening
	s.mu.Unlock()
	k.events <- &v1.StartServerResponse{Event: &v1.StartServerResponse_Closed{Closed: &v1.ServerClosed{Cleanup: fileserve.RedirectCleanupAddr(r.Protocol, listening)}}}
	n, rejected := k.stop()
	reason := "duration expired or canceled"
	if err != nil {
		reason = "error: " + i18n.English(err)
	}
	s.d.Audit("transfer.serve.close", listening, fmt.Sprintf("server=%s proto=%s transfers=%d rejected=%d repeated=%d reason=%q", id, proto+subAudit(sub), n, rejected, k.repeated.Load(), reason))
	if err != nil {
		return service.ErrFrom(ctx, codes.Unavailable, err)
	}
	return nil
}

func (s *svc) StopServer(_ context.Context, r *v1.StopServerRequest) (*v1.StopServerResponse, error) {
	s.d.MarkActive()
	s.mu.Lock()
	srv := s.servers[r.ServerId]
	var listening string
	if srv != nil {
		listening = srv.listening
	}
	s.mu.Unlock()
	if srv == nil {
		return &v1.StopServerResponse{}, nil
	}
	s.d.Audit("transfer.serve.stop", listening, "server="+srv.id)
	srv.cancel()
	return &v1.StopServerResponse{Stopped: true}, nil
}

func (s *svc) ListServers(context.Context, *v1.ListServersRequest) (*v1.ListServersResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := &v1.ListServersResponse{}
	for _, x := range s.servers {
		out.Servers = append(out.Servers, &v1.ServerInfo{ServerId: x.id, Protocol: x.proto, Subprotocol: x.sub, Expires: x.expires.UnixMilli(), Listening: x.listening, StartedUnix: x.started.Unix(),
			Write: x.write, RecvDir: x.recvDir, FromDir: x.fromDir, Transfers: x.transfers.Load(), Rejected: x.rejected.Load()})
	}
	return out, nil
}

// closeSessions es el cierre de seguridad: pasa a failed (y audita) lo que siga activo y cierra el registro del servidor.
func (s *svc) closeSessions(k *sink, srv *server, loc string) {
	srv.reg.Shutdown(func(x service.Stranded) { k.finished(s.d.Audit, srv, x.T, loc, x.ID, x.Total) })
}

// ListTransferSessions da las sesiones y los rechazos de un servidor ("" = todos, Campo incluido).
func (s *svc) ListTransferSessions(ctx context.Context, r *v1.ListTransferSessionsRequest) (*v1.ListTransferSessionsResponse, error) {
	sess, rej, ok := s.d.TransferSessions().List(r.ServerId, i18n.Locale(ctx))
	if !ok {
		return nil, service.Err(ctx, codes.NotFound, "transfer.svc.no_server", i18n.A("id", r.ServerId))
	}
	return &v1.ListTransferSessionsResponse{Sessions: sess, Rejections: rej}, nil
}

func (s *svc) RedirectHint(ctx context.Context, r *v1.RedirectHintRequest) (*v1.RedirectHintResponse, error) {
	if r.Ip != "" {
		if a, err := netip.ParseAddr(strings.Trim(r.Ip, "[]")); err != nil || a.Zone() != "" { // la zona acabaría dentro de un comando
			return nil, bad(ctx, "transfer.svc.bad_listen", "ip", r.Ip)
		}
	}
	loc := i18n.Locale(ctx)
	std := map[string]int32{"tftp": 69, "ftp": 21, "ssh": 22, "scp": 22, "sftp": 22}[r.Protocol]
	if std != 0 && (r.Port == std && runtime.GOOS != "windows" || runtime.GOOS == "windows" && !fileserve.NeedsRule(r.Ip)) {
		return &v1.RedirectHintResponse{StandardPort: std}, nil // ya escucha en el estándar: sin regla ni limpieza
	}
	h := fileserve.RedirectCommandIn(loc, r.Protocol, r.Ip, int(r.Port)) // sin la nota: se copia tal cual; Remove va aparte
	if h == "" && r.Port > 0 && r.Port <= 65535 {
		if code, note := fileserve.RedirectNoteIn(loc, r.Protocol, r.Ip, int(r.Port)); code != "" { // falta la regla por la ruta del programa
			return &v1.RedirectHintResponse{StandardPort: std, Note: note, NoteCode: code}, nil
		}
	}
	if h == "" || r.Port <= 0 || r.Port > 65535 {
		return nil, bad(ctx, "transfer.svc.no_redirect", "proto", r.Protocol)
	}
	return &v1.RedirectHintResponse{StandardPort: std, Nftables: h, Remove: fileserve.RedirectCleanup(r.Protocol, r.Ip, int(r.Port))}, nil
}

// sink: las transferencias reales se auditan; los rechazos (escáneres, nombres equivocados)
// solo se cuentan y se reenvían al cliente sin bloquear, y la recepción nunca espera al stream.
type sink struct {
	events      chan *v1.StartServerResponse
	drained     chan struct{}
	n, rejected atomic.Int64
	repeated    atomic.Int64 // repeticiones agrupadas (HTTP): no son rechazos
}

func newSink(send func(*v1.StartServerResponse) error) *sink {
	k := &sink{events: make(chan *v1.StartServerResponse, 256), drained: make(chan struct{})}
	go func() {
		defer close(k.drained)
		for ev := range k.events {
			send(ev)
		}
	}()
	return k
}

// auditRepeats audita el resumen de repeticiones agrupadas con su primera y última hora.
func auditRepeats(audit func(a, t, d string), id string, x fileserve.Repeats) {
	audit("transfer.serve.repeats", x.Client, fmt.Sprintf("server=%s proto=http %s", id, x.Text()))
}

// onTransfer reenvía la transferencia al cliente con su motivo en el idioma loc; la auditoría lo lleva en inglés.
func (k *sink) onTransfer(audit func(a, t, d string), srv *server, t fileserve.Transfer, loc string) {
	shown := t
	shown.Proto, shown.Subprotocol = service.SSHProto(t.Proto)
	shown.Error = fileserve.ReasonIn(loc, t)
	shown.DirCode = service.DirEN(t.Dir)
	b, _ := json.Marshal(shown)
	ev := &v1.StartServerResponse{Event: &v1.StartServerResponse_TransferJson{TransferJson: string(b)}}
	if t.Rejected && t.Cause == fileserve.CauseRepeat {
		k.repeated.Add(1)
		select {
		case k.events <- ev:
		default:
		}
		return
	}
	if t.Rejected {
		k.rejected.Add(1)
		srv.rejected.Add(1)
		srv.reg.Reject(t)
		select {
		case k.events <- ev:
		default:
		}
		return
	}
	id, total := srv.reg.Finish(t)
	k.finished(audit, srv, t, loc, id, total)
}

// finished cuenta, audita y reenvía una transferencia no rechazada; id y total son los de su sesión ("" si no tuvo).
func (k *sink) finished(audit func(a, t, d string), srv *server, t fileserve.Transfer, loc, id string, total int64) {
	shown := t
	shown.Proto, shown.Subprotocol = service.SSHProto(t.Proto)
	shown.Error = fileserve.ReasonIn(loc, t)
	shown.DirCode = service.DirEN(t.Dir)
	b, _ := json.Marshal(shown)
	ev := &v1.StartServerResponse{Event: &v1.StartServerResponse_TransferJson{TransferJson: string(b)}}
	k.n.Add(1)
	srv.transfers.Add(1)
	session := ""
	if id != "" {
		session = fmt.Sprintf(" session=%s total=%d", id, total)
	}
	audit("transfer.serve.transfer", t.Client, fmt.Sprintf("server=%s proto=%s%s direction=%s file=%q path=%q bytes=%d sha256=%s duration=%s result=%s error=%q%s",
		srv.id, shown.Proto, subAudit(shown.Subprotocol), service.DirEN(t.Dir), t.File, t.Path, t.Bytes, t.SHA256, t.Duration.Round(time.Millisecond), t.Result, fileserve.ReasonIn(i18n.En, t), session))
	k.events <- ev
}

// stop se llama cuando Serve ya terminó (no quedan transferencias en curso).
func (k *sink) stop() (n, rejected int64) {
	close(k.events)
	<-k.drained
	return k.n.Load(), k.rejected.Load()
}

// Module registra el servicio Transfer.
type Module struct{}

func (Module) Register(r ipc.Registrar, d service.Deps) {
	s := newSvc(d)
	d.OnClose(s.close)
	v1.RegisterTransferServiceServer(r, s)
}

// redacted es la URL sin contraseña, para citarla en un error: una URL que no se pudo leer pierde todo su userinfo.
func redacted(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Redacted()
	}
	return userinfoRe.ReplaceAllString(raw, "://")
}

var userinfoRe = regexp.MustCompile(`://[^/@]*@`)

// warnings son los avisos de carpeta de la ayuda, estructurados para la UI.
func warnings(ws []fileserve.DirWarning) []*v1.ServerWarning {
	var out []*v1.ServerWarning
	for _, w := range ws {
		out = append(out, &v1.ServerWarning{Code: w.Code, Message: w.Text, Cmd: w.Cmd})
	}
	return out
}

// subAudit: « sub=scp» o « sub=sftp» en la auditoría de un servidor ssh; vacío en los demás.
func subAudit(sub string) string {
	if sub == "" {
		return ""
	}
	return " sub=" + sub
}
