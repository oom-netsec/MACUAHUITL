import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { CoreAPI } from "../../lib/core";
import { Notice, PathField, errorText } from "../../components/Field";
import { Badge, Page, Section } from "../../components/Page";
import { CopyButton } from "../../components/Data";
import { useInbox } from "../../app/activity";
import { errInfo } from "../../lib/coreError";
import { useT } from "../../lib/i18n";
import type { Key } from "../../lib/i18n/es";
import type { ReviewEvent, ReviewFile, ReviewFinding, ReviewSummary } from "./api";

const ERR_REASONS = ["review.err.not_absolute", "review.err.not_found", "review.err.not_regular", "review.err.unreadable"];

// Cuántos hallazgos hay detrás de uno: line 0 trae la cuenta de los que faltan en length.
const weight = (f: ReviewFinding) => (f.line === 0 ? f.length : 1);
const count = (f: ReviewFile, c: ReviewFinding["confidence"]) => f.findings.filter((x) => x.confidence === c).reduce((n, x) => n + weight(x), 0);
// 0 regla, 1 heurística, 2 saltado, 3 limpio.
const rank = (f: ReviewFile) => (count(f, "rule") ? 0 : count(f, "heuristic") ? 1 : f.skipped ? 2 : 3);

export function ReviewView({ core }: { core: CoreAPI }) {
  const t = useT();
  const [path, setPath] = useState("");
  const [files, setFiles] = useState<ReviewFile[]>([]);
  const [summary, setSummary] = useState<ReviewSummary | null>(null);
  const [state, setState] = useState<"idle" | "running" | "done" | "canceled">("idle");
  const [fail, setFail] = useState("");
  const [incomplete, setIncomplete] = useState("");
  const [showClean, setShowClean] = useState(false);
  const [open, setOpen] = useState<Set<number>>(new Set());
  const cur = useRef<string | null>(null); // runId vigente; null mientras ReviewStart no responde
  const early = useRef<ReviewEvent[]>([]); // eventos que llegan antes de conocer el runId
  const busy = useRef(false);
  const canceling = useRef(false);
  const batch = useRef<ReviewFile[]>([]);
  const frame = useRef(0);

  const flush = useCallback(() => {
    cancelAnimationFrame(frame.current); frame.current = 0;
    const b = batch.current; batch.current = [];
    if (b.length) setFiles((f) => [...f, ...b]);
  }, []);

  const apply = useCallback((e: ReviewEvent) => {
    if (e.kind === "file") {
      batch.current.push(e);
      if (!frame.current) frame.current = requestAnimationFrame(flush); // un setState por cuadro, no por evento
      return;
    }
    flush();
    if (e.kind === "summary") { setSummary(e); return; }
    busy.current = false;
    if (e.error) setIncomplete(errorText(e.error));
    setState(canceling.current ? "canceled" : "done");
  }, [flush]);

  useEffect(() => {
    const off = core.onReview((e) => {
      if (cur.current === null) { if (busy.current) early.current.push(e); return; }
      if (e.runId === cur.current) apply(e);
    });
    return () => { off(); cancelAnimationFrame(frame.current); };
  }, [core, apply]);

  const start = useCallback(async (p: string) => {
    if (busy.current) return;
    busy.current = true; canceling.current = false; cur.current = null; early.current = []; batch.current = [];
    setFiles([]); setSummary(null); setFail(""); setIncomplete(""); setOpen(new Set()); setShowClean(false); setState("running");
    try {
      const id = await core.reviewStart(p.trim(), "");
      cur.current = id;
      early.current.filter((e) => e.runId === id).forEach(apply);
    } catch (e) {
      busy.current = false;
      const r = errInfo(e)?.reason ?? "";
      setFail(ERR_REASONS.includes(r) ? t(r as Key) : errorText(e));
      setState("idle");
    }
    early.current = [];
  }, [core, apply, t]);

  useInbox("review-path", (p) => { setPath(p); void start(p); });

  const cancel = () => { canceling.current = true; if (cur.current) void core.reviewCancel(cur.current); };
  const running = state === "running";

  const rows = useMemo(() => files.map((f, i) => ({ f, i, r: rank(f) })).sort((a, b) => a.r - b.r || a.i - b.i), [files]);
  const clean = rows.filter((x) => x.r === 3).length;
  const shown = showClean ? rows : rows.filter((x) => x.r !== 3);

  // Sin review:summary (cancelada o incompleta) se calcula de lo recibido.
  const sum: ReviewSummary | null = summary ?? (state === "canceled" || incomplete ? {
    runId: "", files: files.length, skipped: files.filter((f) => f.skipped).length, lines: files.reduce((n, f) => n + f.lines, 0),
    masked: files.reduce<Record<string, number>>((m, f) => { for (const [k, v] of Object.entries(f.masked)) m[k] = (m[k] ?? 0) + v; return m; }, {}),
    findingsRule: files.reduce((n, f) => n + count(f, "rule"), 0), findingsHeuristic: files.reduce((n, f) => n + count(f, "heuristic"), 0),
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
          {running && <span aria-live="polite">{t("review.running", { n: files.length })}</span>}
        </div>
      </Section>
      {fail && <Notice kind="error">{fail}</Notice>}
      {state === "canceled" && <Notice kind="info">{t("review.canceled")}</Notice>}
      {incomplete && <Notice kind="error">{t("review.incomplete", { err: incomplete })}</Notice>}
      {sum && (
        <Section title={t("review.summary")}>
          {sum.findingsRule > 0 ? <Notice kind="error">{t("review.sum.rule", { n: sum.findingsRule })}</Notice>
            : sum.findingsHeuristic > 0 ? <Notice kind="warn">{t("review.sum.heur", { n: sum.findingsHeuristic })}</Notice>
            : <Notice kind="ok">{t("review.sum.none")}</Notice>}
          <p>
            <Badge>{t("review.sum.files", { n: sum.files })}</Badge> <Badge>{t("review.sum.lines", { n: sum.lines })}</Badge>
            {sum.skipped > 0 && <> <Badge tone="warn">{t("review.sum.skipped", { n: sum.skipped })}</Badge></>}
            {Object.entries(sum.masked).map(([k, n]) => <Fragment key={k}> <Badge>{`${k} ${n}`}</Badge></Fragment>)}
          </p>
        </Section>
      )}
      {files.length > 0 && (
        <Section title={t("review.files")}>
          <div className="table-wrap">
            <table aria-label={t("review.files")}>
              <thead><tr><th>{t("review.col.name")}</th><th>{t("review.col.lines")}</th><th>{t("review.col.masked")}</th><th>{t("review.col.rule")}</th><th>{t("review.col.heur")}</th><th>{t("review.col.state")}</th></tr></thead>
              <tbody>
                {shown.map(({ f, i }) => {
                  const rc = count(f, "rule"), hc = count(f, "heuristic"), isOpen = open.has(i);
                  const toggle = () => setOpen((s) => { const n = new Set(s); if (!n.delete(i)) n.add(i); return n; });
                  return (
                    <Fragment key={i}>
                      <tr>
                        <td className="mono">{f.findings.length ? <button type="button" className="quiet sm" aria-expanded={isOpen} aria-label={t("review.expand", { name: f.name })} onClick={toggle}>{f.name}</button> : f.name}</td>
                        <td>{f.lines}</td>
                        <td>{Object.values(f.masked).reduce((a, b) => a + b, 0)}</td>
                        <td>{rc}</td><td>{hc}</td>
                        <td>{f.skipped}</td>
                      </tr>
                      {isOpen && (
                        <tr><td colSpan={6}>
                          <ul className="review-findings">
                            {f.findings.map((x, k) => (
                              <li key={k}>
                                <Badge tone={x.confidence === "rule" ? "bad" : "warn"}>{t(x.confidence === "rule" ? "review.badge.rule" : "review.badge.heur")}</Badge>{" "}
                                {x.line === 0
                                  ? t(x.confidence === "rule" ? "review.more.rule" : "review.more.heur", { n: x.length })
                                  : <>
                                      {t("review.finding", { line: x.line, col: x.col, n: x.length, text: x.ruleText })}{" "}
                                      <CopyButton value={`${f.name}:${x.line}:${x.col}`} label={t("review.copyLoc")} text={t("review.copyLoc")} />
                                    </>}
                              </li>
                            ))}
                          </ul>
                        </td></tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
          {clean > 0 && <button type="button" className="sm" onClick={() => setShowClean((v) => !v)}>{showClean ? t("review.hideClean") : t("review.showClean", { n: clean })}</button>}
        </Section>
      )}
    </Page>
  );
}
