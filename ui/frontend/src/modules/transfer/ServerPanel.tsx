import { Fragment, useEffect, useId, useRef, useState } from "react";
import { RunButton } from "../../components/RunButton";
import { Segmented } from "../../components/Segmented";
import { Advanced } from "../../components/Advanced";
import { ListenField, useLocalIPs } from "../../components/ListenField";
import { useBusy } from "../../app/activity";
import { Check, Console, Field, Notice, PathField, TextArea, errorText } from "../../components/Field";
import type { CoreAPI } from "../../lib/core";
import { Badge, EmptyState, ResultPanel, Section } from "../../components/Page";
import { CopyButton, formatDuration } from "../../components/Data";
import { useLang, useT } from "../../lib/i18n";
import type { Key } from "../../lib/i18n/es";
import type { TransferHintInfo, TransferLine, TransferReady, TransferServeParams } from "./api";
import { LivePanel } from "./LivePanel";
import { iosCommands, protoLabel, splitListen, unsafeName } from "./ios";
import { errInfo, type ErrInfo } from "../../lib/coreError";
import { isWindows } from "../../lib/platform";
import { useBatch } from "../../lib/useBatch";
import { showHidden } from "../../lib/safeText";

// Solo estos dos motivos traen una orden para copiar (la app nunca la aplica): sysctl del puerto negado y chmod/icacls de la carpeta de recepción abierta.
const CMD_LABEL: Record<string, Key> = { "fileserve.err.port_denied": "transfer.portDenied.cmd", "fileserve.err.recv_dir_open": "transfer.recvDirOpen.cmd" };
const errCmd = (i?: ErrInfo) => (i && CMD_LABEL[i.reason] ? i.metadata.cmd ?? "" : "");
import { nftLeftoverCmd, portFor, serveProblem, splitList, splitPaths } from "./validate";

interface Srv { runId: string; ready: TransferReady; lines: TransferLine[]; done: boolean; error?: string; legacy: boolean; cleanup?: string; until: number; count: number; rejected: number }

const advKeys: Key[] = ["transfer.err.allow", "transfer.err.anyAllow", "transfer.err.minutes"]; // validaciones de campos dentro del Avanzado general
const protoKeys: Key[] = ["transfer.err.port", "transfer.err.passive"]; // las del Avanzado de cada protocolo
const ownKeys: Key[] = [...protoKeys, "transfer.err.tftpAllow"]; // errores de un protocolo: llevan su nombre; los demás son de campos compartidos
type Sel = "tftp" | "ftp" | "ssh" | "http"; // las casillas; ssh abre SCP y SFTP juntos
const protos: Sel[] = ["tftp", "ftp", "ssh", "http"];
interface Fail { proto: Sel; port: string; text: string; cmd: string; label: Key }
const mkFail = (proto: Sel, port: string, text: string, i?: ErrInfo): Fail => ({ proto, port, text, cmd: errCmd(i), label: CMD_LABEL[i?.reason ?? ""] ?? "transfer.portDenied.cmd" });

const rep = (l: TransferLine) => l.Rejected && l.Cause === "repeat"; // repetida: neutra, no cuenta como rechazo

function Log({ lines }: { lines: TransferLine[] }) {
  const t = useT();
  if (!lines.length) return <p className="meta">{t("transfer.log.empty")}</p>;
  return (
    <div className="table-wrap flat">
    <table>
      <caption>{t("transfer.log")}</caption>
      <thead><tr><th>{t("transfer.log.client")}</th><th>{t("transfer.log.file")}</th><th>{t("transfer.log.bytes")}</th><th>{t("transfer.log.duration")}</th><th>SHA-256</th><th>{t("transfer.log.result")}</th></tr></thead>
      <tbody>
        {lines.map((l, i) => (
          <tr key={i}>
            <td>{l.Client}</td>
            <td>{showHidden(l.File)} <span className="badge">{l.dirCode === "write" ? t("transfer.dir.in") : t("transfer.dir.out")}</span></td>
            <td className="num">{l.Bytes}</td>
            <td className="num">{l.Rejected && !rep(l) ? "" : formatDuration(l.Duration / 1e6)}</td>
            <td className="mono hash">{l.SHA256 ?? ""}</td>
            <td><Badge tone={rep(l) ? "" : l.Result === "ok" ? "ok" : "bad"}>{rep(l) ? t("transfer.log.repeated") : l.Rejected ? t("transfer.log.rejected") : l.Result === "ok" ? t("transfer.log.ok") : t("transfer.log.error")}</Badge> {rep(l) && l.Result === "ok" ? "" : showHidden(l.Error ?? "")}</td>
          </tr>
        ))}
      </tbody>
    </table>
    </div>
  );
}

function Card({ core, s, onStop, onRemove }: { core: CoreAPI; s: Srv; onStop: () => void; onRemove: () => void }) {
  const t = useT();
  const r = s.ready;
  const { host, port } = splitListen(r.listening);
  const [hint, setHint] = useState<TransferHintInfo | null>(null);
  useEffect(() => {
    if (r.protocol !== "http") core.transferHint(r.protocol, host, port).then(setHint).catch(() => {});
  }, [core, r.protocol, host, port]);
  const cmds = iosCommands(r, !!r.recvDir, { ip: t("transfer.ios.ip"), file: t("transfer.ios.file") }).join("\n");
  const skipped = (r.files ?? []).filter(unsafeName).length; // sin orden: su nombre trae controles o caracteres invisibles
  const label = protoLabel(r.protocol, r.subprotocol);
  return (
    <div role="group" id={`srv-${s.runId}`} tabIndex={-1} aria-label={`${label} ${r.listening}`}>
    <ResultPanel pad title={`${label} · ${r.listening}`} status={{ tone: s.done ? "" : "ok", label: s.done ? t("transfer.closed") : t("transfer.active") }}
      actions={s.done ? <button type="button" className="quiet sm" onClick={onRemove}>{t("transfer.remove")}</button> : <button type="button" className="sm" onClick={onStop}>{t("common.stop")}</button>}>
      {s.error && <Notice kind="error">{s.error}</Notice>}
      {r.protocol === "ftp" && <Notice kind="warn">{t("transfer.ftpWarn")}</Notice>}
      {r.protocol === "tftp" && r.recvDir && <Notice kind="warn">{t("transfer.udpWarn")}</Notice>}
      {s.legacy && <Notice kind="warn">{t("transfer.legacyWarn")}</Notice>}
      {r.warnings?.map((w, i) => (
        <Fragment key={`${w.code}-${i}`}>
          <Notice kind="warn">{w.message}</Notice>
          {w.cmd && !s.done && <Console label={t("transfer.warn.cmd")} text={w.cmd} copy={core.copyText} />}
        </Fragment>
      ))}
      <dl className="stats">
        <div><dt>{t("transfer.addr")}</dt><dd className="mono">{r.listening} <CopyButton value={r.listening} label={t("transfer.addr")} /></dd></div>
        {r.user && <div><dt>{t("transfer.user")}</dt><dd className="mono">{r.user} <CopyButton value={r.user} label={t("transfer.user")} /></dd></div>}
        {r.user && !s.done && <div><dt>{t("transfer.password")}</dt><dd className="mono">{r.password} <CopyButton value={r.password} label={t("transfer.password")} /></dd></div>}
        {r.recvDir && <div><dt>{t("transfer.recvAt")}</dt><dd className="mono">{r.recvDir}</dd></div>}
        {r.fromDir && <div><dt>{t("transfer.sendFrom")}</dt><dd className="mono">{r.fromDir}</dd></div>}
      </dl>
      {r.user && <p className="hint">{t("transfer.cred.note")}</p>}
      {r.fingerprints?.map((fp, i) => <p key={fp} className="meta">{t("transfer.fingerprint", { n: i + 1 })}: <code>{fp}</code> <CopyButton value={fp} label={t("transfer.fingerprint", { n: i + 1 })} /></p>)}
      {skipped > 0 && !s.done && <Notice kind="warn">{t("transfer.ios.skipped", { n: skipped })}</Notice>}
      {!s.done && <Console label={t("transfer.ios")} text={cmds} copy={core.copyText} />/* cerrado: la contraseña efímera ya no sirve y no se deja a la vista (va dentro de la URL ftp://) */}
      {hint?.nftables && ( /* sin regla (Linux ya en el puerto estándar): nada que redirigir ni abrir */
        <>
          <Notice kind="warn">{t(hint.standardPort === port ? "transfer.privilegedSame" : "transfer.privileged", { std: hint.standardPort, port })}</Notice>
          <Console label={t("transfer.redirect")} text={hint.nftables} copy={core.copyText} />
          <p className="hint">{t("transfer.redirect.narrow", { ip: host })}</p>
          {hint.remove && <Console label={t("transfer.redirect.remove")} text={hint.remove} copy={core.copyText} />}
        </>
      )}
      {hint?.note && <Notice kind="warn">{hint.note}</Notice> /* sin regla por una ruta insegura: el núcleo explica qué crear a mano; es texto, nunca una orden para copiar */}
      {hint && !hint.nftables && !hint.note && !isWindows() && !s.done && nftLeftoverCmd(r.protocol, host, port) && (
        /* Sin privilegios no se puede ver si quedó una tabla nft vieja que se lleve el tráfico del puerto estándar: se explica y se da la orden. */
        <>
          <p className="hint">{t("transfer.nftLeftover")}</p>
          <Console label={t("transfer.nftLeftover.cmd")} copy={core.copyText}
            text={nftLeftoverCmd(r.protocol, host, port)} />
        </>
      )}
      {s.done && s.cleanup && (
        <>
          <Notice kind="warn">{t("transfer.closed.cleanup")}</Notice>
          <Console label={t("transfer.redirect.remove")} text={s.cleanup} copy={core.copyText} />
        </>
      )}
      <LivePanel serverId={r.serverId} open={!s.done} label={`${label} ${r.listening}`} fetchSessions={core.transferSessions} />
      <Log lines={s.lines} />
    </ResultPanel>
    </div>
  );
}

export function ServerPanel({ core }: { core: CoreAPI }) {
  const t = useT();
  const [on, setOn] = useState<Record<Sel, boolean>>({ tftp: false, ftp: false, ssh: false, http: false }); // ninguna viene marcada
  const [ports, setPorts] = useState<Record<Sel, string>>({ tftp: portFor("tftp"), ftp: portFor("ftp"), ssh: portFor("ssh"), http: portFor("http") });
  const [passive, setPassive] = useState({ min: "", max: "" }); // vacío = el rango del núcleo
  const [listen, setListen] = useState("");
  const [mode, setMode] = useState<"send" | "recv">("send"); // enviar sirve archivos; recibir deja escribir: cada modo manda solo lo suyo
  const write = mode === "recv";
  const [recvDir, setRecvDir] = useState("");
  const [fromDir, setFromDir] = useState("");
  const [files, setFiles] = useState("");
  const [allow, setAllow] = useState("");
  const [minutes, setMinutes] = useState("30");
  const [any, setAny] = useState(false);
  const [legacy, setLegacy] = useState(false);
  const legacyNext = useRef(false); // respaldo si el ready llega antes que el runId de su clic
  const clickNo = useRef(0); // nº de clic de abrir: un fallo tardío de un clic viejo no entra a la lista del actual
  const [err, setErr] = useState(""); // problema de validación: ningún protocolo se abrió
  const [fails, setFails] = useState<Fail[]>([]); // los que no abrieron; los demás siguen
  const [servers, setServers] = useState<Srv[]>([]);
  const seen = useRef(new Set<string>());
  // runId -> lo que pidió su clic. Un done de bind puede llegar antes que la promesa del runId: se guarda y se reconcilia en cuanto se sabe de quién es.
  const runs = useRef(new Map<string, { proto: Sel; port: string; click: number; legacy: boolean }>());
  const orphans = useRef(new Map<string, { msg: string; info?: ErrInfo }>());

  const { ips, err: loadErr, clear: clearLoadErr } = useLocalIPs(core);

  // Las líneas de todos los servidores pasan a pantalla una vez cada FLUSH_MS, en orden y con tope de 500 por servidor.
  // shortcut: la cola es una sola; si un servidor manda más de 4000 líneas en 100 ms, se pierden las pendientes de otro. Cola por runId si llega a pasar.
  // Igual el contador del tablero: cuenta lo que pasa por useBatch y se queda corto cuando este descarta; contar en el handler si importa.
  const batch = useBatch<{ runId: string; line: TransferLine }>((b) => setServers((l) => l.map((s) => {
    const mine = b.filter((x) => x.runId === s.runId);
    // El contador va aparte de las 500 líneas visibles (se recortan); las repetidas no cuentan y los rechazos van por su lado.
    const rejected = mine.filter((x) => x.line.Rejected && !rep(x.line)).length;
    return mine.length ? { ...s, lines: s.lines.concat(mine.map((x) => x.line)).slice(-500), count: s.count + mine.filter((x) => !x.line.Rejected).length, rejected: s.rejected + rejected } : s;
  })), 2000);
  // Montado siempre: cambiar de pestaña no pierde servidores ni su registro.
  useEffect(() => core.onTransfer((e) => {
    if (e.ready) {
      seen.current.add(e.runId);
      const asked = runs.current.get(e.runId)?.legacy ?? legacyNext.current;
      runs.current.delete(e.runId);
      setServers((l) => [...l, { runId: e.runId, ready: e.ready!, lines: [], done: false, count: 0, rejected: 0, until: e.ready!.expires ?? 0, legacy: asked && ["ssh", "scp", "sftp"].includes(e.ready!.protocol) }]);
    } else if (e.line) batch.push({ runId: e.runId, line: e.line });
    else if (e.done) {
      batch.flush(); // ninguna línea pendiente se pierde ni queda después del cierre
      const asked = runs.current.get(e.runId);
      runs.current.delete(e.runId);
      const msg = e.error && errorText(new Error(e.error));
      if (seen.current.has(e.runId)) setServers((l) => l.map((s) => (s.runId === e.runId ? { ...s, done: true, error: msg || undefined, cleanup: e.cleanup } : s)));
      else if (msg) { // sin tarjeta: el servidor no llegó a abrir (bind negado u ocupado, carpeta o regla inválida); StartServer es un stream
        const r = asked;
        if (r && r.click === clickNo.current) setFails((l) => [...l, mkFail(r.proto, r.port, msg, e.errorInfo)]);
        else orphans.current.set(e.runId, { msg, info: e.errorInfo });
      }
    }
  }), [core, batch.push, batch.flush]);
  useBusy(servers.some((s) => !s.done));

  const chosen = protos.filter((p) => on[p]);
  // Lo del otro modo no se ve ni se valida ni se envía, aunque siga escrito.
  const form = (p: Sel) => ({ proto: p, any, listen, port: ports[p], write, recvDir: write ? recvDir : "", fromDir: write ? "" : fromDir, files: write ? "" : files, allow, minutes, passiveMin: p === "ftp" ? passive.min : "", passiveMax: p === "ftp" ? passive.max : "" });
  // Los datos requeridos los nombra el botón (missing); el resto lo explica serveProblem al abrir.
  const [bad, setBad] = useState<{ k: Key | null; p: Sel | null; n: number }>({ k: null, p: null, n: 0 }); // última razón de validación y nº de intento: si cae en un Avanzado, se abre (también al repetir)
  // Con TFTP + recibir la lista de IP es obligatoria: se queda a la vista, fuera de Avanzado.
  const allowVisible = write && on.tftp;
  const allowField = <Field label={t("transfer.allow")} hint={t("transfer.allow.hint")} value={allow} onChange={setAllow} />;
  const [starting, setStarting] = useState(false); // las promesas de abrir siguen pendientes: otro clic no abre otros servidores
  const start = async () => {
    for (const p of chosen) {
      const k = serveProblem(form(p));
      setBad((b) => ({ k, p, n: b.n + 1 }));
      if (k) { setErr(ownKeys.includes(k) ? `${protoLabel(p)}: ${t(k)}` : t(k)); setFails([]); return; } // ninguno se abre a medias
    }
    const dup = chosen.find((p, i) => chosen.findIndex((q) => ports[q].trim() === ports[p].trim()) !== i);
    if (dup) { setErr(t("transfer.err.portDup", { port: ports[dup].trim() })); setFails([]); return; }
    setErr(""); setFails([]); setStopErr(""); clearLoadErr();
    const click = ++clickNo.current;
    const host = any ? "0.0.0.0" : listen;
    legacyNext.current = on.ssh && legacy;
    const params = (p: Sel): TransferServeParams => ({
      protocol: p, listen: host.includes(":") ? `[${host}]:${ports[p]}` : `${host}:${ports[p]}`, allowAny: any,
      files: splitPaths(form(p).files), fromDir: form(p).fromDir, write, recvDir: form(p).recvDir, allow: splitList(allow), seconds: Number(minutes) * 60, legacySsh: p === "ssh" && legacy,
      ...(p === "ftp" && passive.min && passive.max ? { passiveMin: Number(passive.min), passiveMax: Number(passive.max) } : {}),
    });
    setStarting(true);
    try {
      const res = await Promise.allSettled(chosen.map((p) => core.transferServe(params(p))));
      res.forEach((r, i) => {
        const [proto, port] = [chosen[i], ports[chosen[i]]];
        if (r.status === "rejected") return setFails((l) => [...l, mkFail(proto, port, errorText(r.reason), errInfo(r.reason))]);
        if (!seen.current.has(r.value)) runs.current.set(r.value, { proto, port, click, legacy: proto === "ssh" && legacy });
        const o = orphans.current.get(r.value);
        if (o) { orphans.current.delete(r.value); runs.current.delete(r.value); if (click === clickNo.current) setFails((l) => [...l, mkFail(proto, port, o.msg, o.info)]); }
      });
    } finally {
      setStarting(false);
    }
  };
  const [stopErr, setStopErr] = useState("");
  const [stopping, setStopping] = useState(false);
  const stopAll = async (list: Srv[]) => {
    setStopErr(""); setStopping(true);
    const res = await Promise.allSettled(list.map((s) => core.transferStop(s.ready.serverId)));
    setStopping(false);
    const closed = new Set(list.filter((_, i) => res[i].status === "fulfilled").map((s) => s.runId));
    setServers((l) => l.map((x) => (closed.has(x.runId) ? { ...x, done: true } : x)));
    setStopErr(list.flatMap((s, i) => { const r = res[i]; return r.status === "rejected" ? [`${protoLabel(s.ready.protocol, s.ready.subprotocol)} ${s.ready.listening}: ${errorText(r.reason)}`] : []; }).join(" · "));
  };
  const detail = (s: Srv) => { const el = document.getElementById(`srv-${s.runId}`); el?.scrollIntoView?.({ block: "start" }); el?.focus(); };
  const [, tick] = useState(0);
  const active = servers.filter((s) => !s.done);
  useEffect(() => { if (!active.length) setStopErr(""); }, [active.length]); // sin tablero no queda un error de parada colgado
  useEffect(() => { if (!active.length) return; const h = window.setInterval(() => tick((n) => n + 1), 30_000); return () => window.clearInterval(h); }, [active.length > 0]); // «en N min» se refresca
  const setPort = (p: Sel, v: string) => setPorts((o) => ({ ...o, [p]: v }));
  const protoOpts = (p: Sel) => (
    <Advanced label={t("transfer.opts", { p: protoLabel(p) })} changed={[ports[p] !== portFor(p), p === "ftp" && (passive.min !== "" || passive.max !== "")].filter(Boolean).length}
      forceOpen={bad.p === p && bad.k && protoKeys.includes(bad.k) ? bad.n : 0}>
      <div className="field-row">
        <Field label={t("transfer.port.of", { p: protoLabel(p) })} hint={t("transfer.port.hint")} type="number" value={ports[p]} onChange={(v) => setPort(p, v)} w="sm" />
        {p === "ftp" && <Field label={t("transfer.passive.min")} hint={t("transfer.passive.hint")} type="number" value={passive.min} onChange={(v) => setPassive((o) => ({ ...o, min: v }))} w="sm" />}
        {p === "ftp" && <Field label={t("transfer.passive.max")} type="number" value={passive.max} onChange={(v) => setPassive((o) => ({ ...o, max: v }))} w="sm" />}
      </div>
    </Advanced>
  );
  const lang = useLang();
  const httpHint = useId();
  return (
    <>
      {active.length > 0 && (
        <Section title={t("transfer.board")}>
          <div className="actions"><button type="button" disabled={stopping} onClick={() => stopAll(active)}>{t("transfer.board.stopAll")}</button></div>
          {stopErr && <Notice kind="error">{stopErr}</Notice>}
          <div className="table-wrap flat">
            <table>
              <caption>{t("transfer.board")}</caption>
              <thead><tr><th>{t("transfer.board.proto")}</th><th>{t("transfer.addr")}</th><th>{t("transfer.board.uploads")}</th><th>{t("transfer.board.until")}</th><th>{t("transfer.board.count")}</th><th><span className="sr">{t("transfer.board.actions")}</span></th></tr></thead>
              <tbody>
                {active.map((s) => {
                  const label = `${protoLabel(s.ready.protocol, s.ready.subprotocol)} ${s.ready.listening}`;
                  return (
                    <tr key={s.runId}>
                      <td>{protoLabel(s.ready.protocol, s.ready.subprotocol)}</td>
                      <td className="mono">{s.ready.listening} <CopyButton value={s.ready.listening} label={t("transfer.addr")} /></td>
                      <td>{s.ready.recvDir ? t("transfer.board.yes") : t("transfer.board.no")}</td>
                      <td>{s.until ? t("transfer.board.untilAt", { time: new Date(s.until).toLocaleTimeString(lang, { hour: "2-digit", minute: "2-digit" }), n: Math.max(0, Math.ceil((s.until - Date.now()) / 60_000)) }) : "—"}</td>
                      <td className="num">{s.count}{s.rejected > 0 && ` (${t("transfer.board.rej", { n: s.rejected })})`}</td>
                      <td>
                        <button type="button" className="quiet sm" aria-label={t("transfer.board.detail", { p: label })} onClick={() => detail(s)}>{t("transfer.board.detailBtn")}</button>
                        <button type="button" className="sm" aria-label={t("transfer.board.stop", { p: label })} onClick={() => stopAll([s])}>{t("common.stop")}</button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Section>
      )}
      <Section title={t("transfer.form.server")}>
        <fieldset>
          <legend>{t("transfer.protos")}</legend>
          {protos.map((p) => (
            <Fragment key={p}>
              <Check label={protoLabel(p)} checked={on[p]} disabled={p === "http" && write} describedBy={p === "http" && write ? httpHint : undefined}
                onChange={(v) => setOn((o) => ({ ...o, [p]: v }))} />
              {p === "http" && write && <p className="hint" id={httpHint}>{t("transfer.mode.httpRo")}</p>}
              {on[p] && p === "tftp" && <Notice kind="warn">{t("transfer.tftpWarn")}</Notice>}
              {on[p] && p === "tftp" && write && <Notice kind="warn">{t("transfer.udpWarn")}</Notice>}
              {on[p] && p === "ftp" && <Notice kind="warn">{t("transfer.ftpWarn")}</Notice>}
              {on[p] && protoOpts(p)}
              {on[p] && p === "ssh" && <Check label={t("transfer.legacy.server")} checked={legacy} onChange={setLegacy} />}
              {on[p] && p === "ssh" && <p className="hint">{t("transfer.legacy.server.hint")}</p>}
            </Fragment>
          ))}
        </fieldset>
        <div className="field-row">
          <ListenField label={t("transfer.listen")} hint={t("transfer.listen.hint")} value={listen} onChange={setListen} any={any} onAny={setAny} ips={ips} />
        </div>
        <Segmented legend={t("transfer.mode")} value={mode} onChange={(m) => { setMode(m); if (m === "recv") setOn((o) => ({ ...o, http: false })); /* el núcleo no recibe por HTTP */ }} options={[["send", t("transfer.mode.send")], ["recv", t("transfer.mode.recv")]]} />
        {!write && <PathField label={t("transfer.fromDir")} hint={t("transfer.fromDir.hint")} value={fromDir} onChange={setFromDir} pick={() => core.pickPath({ title: t("transfer.fromDir"), directory: true })} />}
        {!write && <TextArea label={t("transfer.files")} hint={t("transfer.files.hint")} value={files} onChange={setFiles} rows={2} mono />}
        {write && <PathField label={t("transfer.recvDir")} hint={t("transfer.recvDir.hint")} value={recvDir} onChange={setRecvDir} pick={() => core.pickPath({ title: t("transfer.recvDir"), directory: true })} />}
        {allowVisible && allowField}
        <Advanced changed={[minutes !== "30", !allowVisible && allow.trim() !== ""].filter(Boolean).length} forceOpen={bad.k && advKeys.includes(bad.k) && !(allowVisible && bad.k === "transfer.err.allow") ? bad.n : 0}>
          <div className="field-row">
            <Field label={t("transfer.minutes")} type="number" value={minutes} onChange={setMinutes} w="sm" />
          </div>
          {!allowVisible && allowField}
        </Advanced>
        {any && <Notice kind="warn">{t("transfer.any.warn")}</Notice>}
        <div className="actions"><RunButton primary kbd disabled={starting} onClick={start} missing={[!chosen.length && t("need.proto"), !any && !listen && t("need.listen"), !write && !fromDir && splitPaths(files).length === 0 && t("need.serveFiles")]}>{t("transfer.open")}</RunButton></div>
        {(err || loadErr) && <Notice kind="error">{err || loadErr}</Notice>}
        {fails.length > 0 && (
          <Notice kind="error">
            <ul>
              {fails.map((f, i) => (
                <li key={i}>
                  {t("transfer.fail", { p: protoLabel(f.proto), port: f.port, msg: f.text })}
                  {f.cmd && <Console label={t(f.label)} text={f.cmd} copy={core.copyText} />}
                </li>
              ))}
            </ul>
          </Notice>
        )}
      </Section>
      {servers.length === 0 && <EmptyState icon="upload" title={t("transfer.servers.none")} />}
      {servers.map((s) => (
        <Card key={s.runId} core={core} s={s} onStop={() => stopAll([s])} onRemove={() => setServers((l) => l.filter((x) => x.runId !== s.runId))} />
      ))}
    </>
  );
}
