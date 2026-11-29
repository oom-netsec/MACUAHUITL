import { Fragment, memo, useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import type { CoreAPI } from "../../lib/core";
import { Notice, PathField, errorText } from "../../components/Field";
import { Badge, Page, Section } from "../../components/Page";
import { CopyButton } from "../../components/Data";
import { useBusy, useInbox } from "../../app/activity";
import { errInfo } from "../../lib/coreError";
import { useT } from "../../lib/i18n";
import type { Key } from "../../lib/i18n/es";
import "./review.css";
import type { ReviewEvent, ReviewFile, ReviewFinding, ReviewSummary } from "./api";

const ERR_REASONS = ["review.err.not_absolute", "review.err.not_found", "review.err.not_regular", "review.err.unreadable"];

// Cuántos hallazgos hay detrás de uno: line 0 trae la cuenta de los que faltan en length.
const weight = (f: ReviewFinding) => (f.line === 0 ? f.length : 1);
const count = (f: ReviewFile, c: ReviewFinding["confidence"]) => f.findings.filter((x) => x.confidence === c).reduce((n, x) => n + weight(x), 0);
// Lo derivado de un archivo se calcula una vez, al llegar. rank: 0 regla, 1 heurística, 2 saltado, 3 limpio.
interface Row { f: ReviewFile; i: number; rc: number; hc: number; mt: number; rank: number }
const toRow = (f: ReviewFile, i: number): Row => {
  const rc = count(f, "rule"), hc = count(f, "heuristic");
  return { f, i, rc, hc, mt: Object.values(f.masked).reduce((a, b) => a + b, 0), rank: rc ? 0 : hc ? 1 : f.skippedCode || f.skipped ? 2 : 3 };
};

const FileRow = memo(function FileRow({ row, open, onToggle }: { row: Row; open: boolean; onToggle: (i: number) => void }) {
  const t = useT();
  const { f, i } = row;
  const det = useId();
  return (
    <>
      <tr>
        <td className="mono">{f.findings.length ? <button type="button" className="quiet sm" aria-expanded={open} aria-controls={open ? det : undefined} aria-label={t("review.expand", { name: f.name })} onClick={() => onToggle(i)}>{f.name}</button> : f.name}</td>
        <td>{f.lines}</td><td>{row.mt}</td><td>{row.rc}</td><td>{row.hc}</td>
        <td>{f.skipped || f.skippedCode || t("review.state.ok")}</td>
      </tr>
      {open && (
        <tr id={det}><td colSpan={6}>
          <ul className="review-findings">
            {f.findings.map((x, k) => (
              <li key={k}>
                <Badge tone={x.confidence === "rule" ? "bad" : "warn"}>{t(x.confidence === "rule" ? "review.badge.rule" : "review.badge.heur")}</Badge>{" "}
                {x.line === 0
                  ? (x.confidence === "rule" ? t("review.more.rule", { n: x.length }) : t("review.more.heur", { n: x.length, rule: x.ruleText }))
                  : <>
                      <span className="loc">{t("review.finding", { line: x.line, col: x.col, n: x.length, text: x.ruleText })}</span>{" "}
                      <CopyButton value={`${f.name}:${x.line}:${x.col}`} label={t("review.locLabel", { loc: `${f.name}:${x.line}:${x.col}` })} />
                    </>}
              </li>
            ))}
          </ul>
        </td></tr>
      )}
    </>
  );
});

export function ReviewView({ core }: { core: CoreAPI }) {
  const t = useT();
  const tr = useRef(t); tr.current = t; // apply no depende de t: cambiar de idioma no debe reiniciar la suscripción
  const [path, setPath] = useState("");
  const [ranPath, setRanPath] = useState("");
  const [rows, setRows] = useState<Row[]>([]);
  const [summary, setSummary] = useState<ReviewSummary | null>(null);
  const [state, setState] = useState<"idle" | "running" | "done" | "canceled">("idle");
  const [fail, setFail] = useState("");
  const [incomplete, setIncomplete] = useState("");
  const [other, setOther] = useState(""); // ruta que llegó de Patrol con otra revisión en curso
  const [showClean, setShowClean] = useState(false);
  const [open, setOpen] = useState<Set<number>>(new Set());
  const cur = useRef<string | null>(null); // runId vigente; null mientras ReviewStart no responde
  const early = useRef<ReviewEvent[]>([]); // eventos que llegan antes de conocer el runId
  const busy = useRef(false);
  const canceling = useRef(false);
  const gotSummary = useRef(false);
  const batch = useRef<ReviewFile[]>([]);
  const total = useRef(0);
  const frame = useRef(0);
  const otherRef = useRef("");

  const flush = useCallback(() => {
    cancelAnimationFrame(frame.current); frame.current = 0;
    const b = batch.current; batch.current = [];
    if (b.length) { const n = total.current; total.current += b.length; setRows((r) => [...r, ...b.map((f, k) => toRow(f, n + k))]); }
  }, []);

  const apply = useCallback((e: ReviewEvent) => {
    if (e.kind === "file") {
      batch.current.push(e);
      if (!frame.current) frame.current = requestAnimationFrame(flush); // un setState por cuadro, no por evento
      return;
    }
    flush();
    if (e.kind === "summary") { gotSummary.current = true; setSummary(e); return; }
    busy.current = false;
    if (otherRef.current) { setPath(otherRef.current); otherRef.current = ""; setOther(""); } // la ruta que esperaba pasa al campo, sin arrancar sola
    if (gotSummary.current) e = { ...e, error: undefined }; // el resumen real ya cerró la revisión: un error tardío no la vuelve incompleta
    const reason = e.errorInfo?.reason ?? "";
    if (e.error && ERR_REASONS.includes(reason)) { // respaldo: un error de uso que llegó por review:done es un error de inicio
      total.current = 0; setRows([]); setFail(tr.current(reason as Key)); setState("idle"); return;
    }
    if (e.error) setIncomplete(errorText(e.error));
    setState(canceling.current && !gotSummary.current ? "canceled" : "done");
  }, [flush]);

  const cancelRun = useCallback((id: string) => core.reviewCancel(id).catch((e) => { if (busy.current && errInfo(e)?.reason !== "bridge.err.run_gone") setFail(errorText(e)); }), [core]);

  useEffect(() => {
    const off = core.onReview((e) => {
      if (cur.current === null) { if (busy.current) early.current.push(e); return; }
      if (e.runId === cur.current) apply(e);
    });
    return () => {
      canceling.current = true; // si el id aún no llegó, se cancela al llegar
      off(); cancelAnimationFrame(frame.current); frame.current = 0;
      if (busy.current && cur.current) void core.reviewCancel(cur.current).catch(() => {});
    };
  }, [core, apply]);

  const start = useCallback(async (p: string) => {
    busy.current = true; canceling.current = false; gotSummary.current = false; cur.current = null; early.current = []; batch.current = []; total.current = 0;
    setRows([]); setSummary(null); setFail(""); setIncomplete(""); setOther(""); otherRef.current = ""; setOpen(new Set()); setShowClean(false); setRanPath(p.trim()); setState("running");
    try {
      const id = await core.reviewStart(p.trim(), "");
      cur.current = id;
      if (canceling.current) void cancelRun(id); // se pidió cancelar antes de conocer el id
      early.current.filter((e) => e.runId === id).forEach(apply);
    } catch (e) {
      busy.current = false;
      const r = errInfo(e)?.reason ?? "";
      setFail(ERR_REASONS.includes(r) ? t(r as Key) : errorText(e));
      setState("idle");
    }
    early.current = [];
  }, [core, apply, cancelRun, t]);

  useInbox("review-path", (p) => {
    if (busy.current) { otherRef.current = p; setOther(p); return; }
    setPath(p); void start(p);
  });

  const cancel = () => { canceling.current = true; if (cur.current) void cancelRun(cur.current); };
  const running = state === "running";
  useBusy(running);
  const toggle = useCallback((i: number) => setOpen((s) => { const n = new Set(s); if (!n.delete(i)) n.add(i); return n; }), []);

  const sorted = useMemo(() => [...rows].sort((a, b) => a.rank - b.rank || a.i - b.i), [rows]);
  const clean = sorted.filter((x) => x.rank === 3).length;
  const shown = showClean ? sorted : sorted.filter((x) => x.rank !== 3);

  // Sin review:summary (cancelada o incompleta) se calcula de lo recibido; nunca da el aviso verde.
  const computed = !summary && (state === "canceled" || !!incomplete);
  const sum: ReviewSummary | null = summary ?? (computed ? {
    runId: "", files: rows.length, skipped: rows.filter((x) => x.f.skippedCode || x.f.skipped).length, lines: rows.reduce((n, x) => n + x.f.lines, 0),
    masked: rows.reduce<Record<string, number>>((m, x) => { for (const [k, v] of Object.entries(x.f.masked)) m[k] = (m[k] ?? 0) + v; return m; }, {}),
    findingsRule: rows.reduce((n, x) => n + x.rc, 0), findingsHeuristic: rows.reduce((n, x) => n + x.hc, 0),
  } : null);

  return (
    <Page title={t("nav.review")} description={t("review.desc")}>
      <Section title={t("review.sec")} description={t("review.note")}>
        <PathField label={t("review.path")} value={path} onChange={setPath} pick={() => core.pickPath({ title: t("review.path"), directory: true })} />
        {!path.trim() && <p className="hint">{t("review.missing")}</p>}
        <div className="actions">
          <button className="primary" disabled={!path.trim() || running} aria-busy={running} onClick={() => void start(path)}>{t("review.run")}<kbd aria-hidden="true">Ctrl ↵</kbd></button>
          <button type="button" disabled={running} onClick={async () => { const p = await core.pickPath({ title: t("review.path") }); if (p) setPath(p); }}>{t("review.pickFile")}</button>
          {running && <button type="button" onClick={cancel}>{t("common.cancel")}</button>}
          {running && <span>{t("review.running", { n: rows.length })}</span>}
        </div>
      </Section>
      {other && <Notice kind="warn">{t("review.busy", { path: other })}</Notice>}
      {fail && <Notice kind="error">{fail}</Notice>}
      {state === "canceled" && <Notice kind="info">{t("review.canceled")}</Notice>}
      {incomplete && <Notice kind="error">{t("review.incomplete", { err: incomplete })}</Notice>}
      {sum && (
        <Section title={`${t("review.summary")} · ${ranPath}`}>
          {sum.findingsRule > 0 ? <Notice kind="error">{t("review.sum.rule", { n: sum.findingsRule })}</Notice>
            : sum.findingsHeuristic > 0 && <Notice kind="warn">{t("review.sum.heur", { n: sum.findingsHeuristic })}</Notice>}
          {sum.findingsRule === 0 && sum.skipped > 0 && <Notice kind="warn">{t("review.sum.skippedNote", { n: sum.skipped })}</Notice>}
          {sum.findingsRule === 0 && sum.findingsHeuristic === 0 && sum.skipped === 0 && (
            sum.files === 0 && !computed ? <Notice kind="info">{t("review.sum.noFiles")}</Notice>
              : computed ? <Notice kind="info">{t("review.sum.noneSoFar")}</Notice>
              : <Notice kind="ok">{t("review.sum.none")}</Notice>)}
          <p>
            <Badge>{t("review.sum.files", { n: sum.files })}</Badge> <Badge>{t("review.sum.lines", { n: sum.lines })}</Badge>
            {sum.skipped > 0 && <> <Badge tone="warn">{t("review.sum.skipped", { n: sum.skipped })}</Badge></>}
            {Object.entries(sum.masked).map(([k, n]) => <Fragment key={k}> <Badge>{k === "other" ? t("review.sum.other", { n }) : `${k} ${n}`}</Badge></Fragment>)}
          </p>
        </Section>
      )}
      {rows.length > 0 && (
        <Section title={t("review.files")}>
          <div className="table-wrap">
            <table aria-label={t("review.files")}>
              <thead><tr><th>{t("review.col.name")}</th><th>{t("review.col.lines")}</th><th>{t("review.col.masked")}</th><th>{t("review.col.rule")}</th><th>{t("review.col.heur")}</th><th>{t("review.col.state")}</th></tr></thead>
              <tbody>{shown.map((row) => <FileRow key={row.i} row={row} open={open.has(row.i)} onToggle={toggle} />)}</tbody>
            </table>
          </div>
          {clean > 0 && <button type="button" className="sm" onClick={() => setShowClean((v) => !v)}>{showClean ? t("review.hideClean") : t("review.showClean", { n: clean })}</button>}
        </Section>
      )}
    </Page>
  );
}
