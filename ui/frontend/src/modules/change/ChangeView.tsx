import { Advanced } from "../../components/Advanced";
import { RunButton } from "../../components/RunButton";
import { useEffect, useId, useState } from "react";
import { CredentialSelect, useCredentials } from "../../components/CredentialSelect";
import type { ChangeSummary, CoreAPI, LoginResult } from "../../lib/core";
import { Field, Notice, TextArea, errorText } from "../../components/Field";
import { Badge, EmptyState, Page, ResultPanel, Section, TabPanels, Tabs, useResult, type Tone } from "../../components/Page";
import { Hl, Terminal } from "../../components/Terminal";
import { ExportMenu } from "../../components/Files";
import { levelKey, reportMarkdown, verdictCounts, verdictKey, diffCounts, type DeviceReport } from "./report";
import { parseTargets, targetSpec } from "../../lib/targets";
import { useT } from "../../lib/i18n";
import { type AcceptedKey, hostKeysFromLogin } from "../../lib/hostkeys";
import { TargetsField } from "../inventory/TargetField";
import { HostKeyTrust } from "../../components/HostKeyTrust";
import { outputsErrorText } from "../../lib/outputsError";
import { jobState } from "../../lib/vocab";
import type { Key } from "../../lib/i18n/es";
import { tabInbox, useInbox } from "../../app/activity";
import "./change.css";
import { PendingRollbacks } from "../../components/PendingRollbacks";
import { AssistBanner, AssistExecution } from "../../components/AssistRun";
import { assistOwner } from "../../app/useShellStatus";
import { tabs as subs } from "./tabs";

// Ventana de cambio: la app solo recolecta (Patrol, comandos de lectura) y compara.
// Nunca aplica configuración.

type Sub = "prepost" | "upgrade" | "compliance";

const verdictTone: Record<string, Tone> = { ok: "ok", review: "warn", regression: "bad" };
const stateTone = (s: string): Tone => (s === "completed" ? "ok" : s === "failed" ? "bad" : s ? "info" : "");

// El peor veredicto de los equipos resume el cambio.
function worst(devs: DeviceReport[], t: (k: Key) => string): { tone: Tone; label: string } {
  const v = devs.some((d) => d.verdict === "regression") ? "regression" : devs.some((d) => d.verdict === "review") ? "review" : "ok";
  return { tone: verdictTone[v], label: t(verdictKey[v]) };
}

function PrePost({ core, active = true }: { core: CoreAPI; active?: boolean }) {
  const t = useT();
  const { creds, vault, error: vaultError } = useCredentials(core);
  const [changes, setChanges] = useState<ChangeSummary[]>([]);
  const [name, setName] = useState("");
  const [targets, setTargets] = useState("");
  const [cred, setCred] = useState("");
  const [out, setOut] = useState("");
  const [current, setCurrent] = useState("");
  const [login, setLogin] = useState<LoginResult[]>([]);
  const [phase, setPhase] = useState<"pre" | "post">("pre"); // la captura que quedó sin armar: «Confiar y reintentar» la repite
  const [msg, setMsg] = useState<{ kind: "info" | "warn"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [devices, setDevices] = useState<DeviceReport[] | null>(null);
  const [note, setNote] = useState("");
  const [rep, setRep] = useState<{ name: string; json: string } | null>(null);
  const [unmasked, setUnmasked] = useState(false);

  const refresh = () => core.listChanges().then(setChanges).catch((e) => setErr(errorText(e)));
  useEffect(() => { if (active) refresh(); }, [core, active]); // la subvista sigue montada: al volver a ella se relee (una captura pudo terminar)

  const guard = async (f: () => Promise<void>) => {
    setErr(""); setMsg(null);
    try {
      await f();
    } catch (e) {
      setErr(outputsErrorText(e, t));
    }
  };
  const create = () => guard(async () => {
    const id = await core.changeCreate({ name, targets: parseTargets(targets).map(targetSpec), defaultCredentialId: cred, outputDir: out });
    setCurrent(id); setLogin([]); setDevices(null);
    setMsg({ kind: "info", text: t("change.created", { id }) });
    await refresh();
  });
  // accepted: pares (equipo, huella) aceptados con un clic, solo para este reintento.
  const capture = (ph: "pre" | "post", accepted: AcceptedKey[] = []) => guard(async () => {
    setPhase(ph); setLogin([]); // el reintento apunta siempre a la captura más reciente, no a la huella o fase de la anterior
    setBusy(true);
    try {
      await runCapture(ph, accepted);
    } finally {
      setBusy(false);
    }
  });
  const runCapture = async (ph: "pre" | "post", accepted: AcceptedKey[]) => {
    const r = await core.changeCapture(current, ph, [], accepted, []);
    if (r.armed) {
      setMsg({ kind: "info", text: t("change.capturing", { phase: ph.toUpperCase(), job: r.jobId }) });
    } else {
      setMsg({ kind: "warn", text: t("change.unarmed", { job: r.jobId, detail: r.detail }) });
      setLogin(await core.loginTest(r.jobId));
    }
    await refresh();
  };
  const showReport = (id: string) => guard(async () => {
    const r = await core.changeReport(id, "", "");
    const rep = JSON.parse(r.json) as { devices?: DeviceReport[]; note?: string; unmasked?: boolean };
    setDevices(rep.devices ?? []); setNote(rep.note ?? ""); setUnmasked(!!rep.unmasked);
    setRep({ name: changes.find((c) => c.id === id)?.name ?? id, json: JSON.stringify(rep, null, 2) });
  });

  return (
    <>
      <Section title={t("change.sec.new")} description={t("change.prepost.hint")}>
        <div className="field-row">
          <Field label={t("change.name")} value={name} onChange={setName} w="md" />
          <TargetsField core={core} value={targets} onChange={setTargets} rows={2} onPickCredential={(id) => { if (!cred && creds.some((c) => c.id === id)) setCred(id); }} />
        </div>
        <div className="field-row">
          <CredentialSelect creds={creds} vault={vault} vaultError={vaultError} value={cred} onChange={setCred} />
        </div>
        <Advanced changed={out !== "" ? 1 : 0}>
          <Field label={t("change.outDir")} value={out} onChange={setOut} w="lg" mono />
        </Advanced>
        <div className="actions">
          <RunButton primary kbd onClick={create} missing={[!name && t("need.name"), !targets && t("need.targets"), !cred && t("need.cred")]}>{t("change.create")}</RunButton>
        </div>
      </Section>
      {msg && <Notice kind={msg.kind}>{msg.text}</Notice>}
      {err && <Notice kind="error">{err}</Notice>}
      {current && (
        <Section title={t("change.sec.capture")}>
          <div className="actions">
            <button disabled={busy} onClick={() => capture("pre")}>{t("change.capture", { phase: "PRE" })}</button>
            <button disabled={busy} onClick={() => capture("post")}>{t("change.capture", { phase: "POST" })}</button>
          </div>
          {hostKeysFromLogin(login).length > 0 && <HostKeyTrust items={hostKeysFromLogin(login)} busy={busy} onTrust={(keys) => capture(phase, keys)} />}
          {login.filter((l) => !l.passed && !hostKeysFromLogin([l]).length).map((l) => <Notice key={l.target} kind="warn"><code>{l.target}</code> {l.failedStep} {l.detail}</Notice>)}
        </Section>
      )}
      <Section title={t("change.sec.list")}>
        {changes.length === 0 ? <EmptyState icon="layers" title={t("change.empty.title")}>{t("change.empty")}</EmptyState> : (
          <div className="table-wrap change-table">
            <table>
              <thead><tr><th>{t("change.col.change")}</th><th>PRE</th><th>POST</th><th><span className="sr">{t("change.col.actions")}</span></th></tr></thead>
              <tbody>
                {changes.map((c) => (
                  <tr key={c.id}>
                    <td><button className="quiet sm" onClick={() => { setCurrent(c.id); setLogin([]); }} aria-current={current === c.id ? "true" : undefined}>{c.name}</button></td>
                    <td>{c.preState ? <Badge tone={stateTone(c.preState)}>{jobState(t, c.preState)}</Badge> : "—"}</td>
                    <td>{c.postState ? <Badge tone={stateTone(c.postState)}>{jobState(t, c.postState)}</Badge> : "—"}</td>
                    <td className="row-actions"><ReportButton c={c} t={t} onClick={() => showReport(c.id)} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
      {devices && rep && (
        <div aria-live="polite">
          <ResultPanel title={t("change.sum.title")} status={worst(devices, t)} meta={t("change.sum.counts", verdictCounts(devices))}
            actions={<ExportMenu name={rep.name} formats={[{ fmt: "md", data: () => reportMarkdown(rep.name, devices, note, t) }, { fmt: "json", data: () => rep.json }]} />} />
          {devices.map((d) => (
            <ResultPanel key={d.address} title={`${d.hostname || d.address} (${d.address})`} meta={d.config_diff.length > 0 ? t("change.diffCount", diffCounts(d.config_diff)) : undefined} status={{ tone: verdictTone[d.verdict] ?? "", label: verdictKey[d.verdict] ? t(verdictKey[d.verdict]) : d.verdict }}>
              {d.findings.length > 0 && (
                <div className="table-wrap flat">
                  <table>
                    <thead><tr><th>{t("change.col.level")}</th><th>{t("change.col.facet")}</th><th>{t("change.col.detail")}</th></tr></thead>
                    <tbody>
                      {d.findings.map((f, i) => (
                        <tr key={i}>
                          <td><Badge tone={verdictTone[f.level] ?? ""}>{levelKey[f.level] ? t(levelKey[f.level]) : f.level}</Badge></td>
                          <td className="mono">{f.facet}</td>
                          <td className="mono wrap">{f.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {d.config_diff.length > 0 && <p className="panel-body meta">{t("change.diffNote")}</p>}
              {d.config_diff.length > 0 && (
                <Terminal as="ul" aria-label={t("change.configDiff")}>
                  {d.config_diff.map((l, i) => <li key={i} data-op={l.startsWith("-") ? "-" : l.startsWith("+") ? "+" : " "}><Hl text={l} /></li>)}
                </Terminal>
              )}
              {d.findings.length === 0 && d.config_diff.length === 0 && <p className="panel-body meta">{t("change.noFindings")}</p>}
            </ResultPanel>
          ))}
          {unmasked && <Notice kind="warn">{t("evidence.unmasked")}</Notice>}
          {note && <Notice kind="info">{note}</Notice>}
        </div>
      )}
    </>
  );
}

function Upgrade({ core }: { core: CoreAPI }) {
  const t = useT();
  const [outputs, setOutputs] = useState("");
  const [image, setImage] = useState("");
  const [size, setSize] = useState("");
  const [md5, setMd5] = useState("");
  const [verify, setVerify] = useState("");
  const r = useResult<{ text: string }>();
  const check = () => r.run(() => core.upgradeCheck({ outputs, image, size: Number(size) || 0, md5, verify }));
  return (
    <>
      <Section title={t("change.sub.upgrade")} description={t("change.upgrade.hint")}>
        <TextArea label={t("change.upgrade.outputs")} value={outputs} onChange={setOutputs} rows={8} />
        <div className="field-row">
          <Field label={t("change.upgrade.image")} value={image} onChange={setImage} w="lg" mono />
        </div>
        <Advanced label={t("change.upgrade.integrity")} changed={[size, md5, verify].filter(Boolean).length}>
          <div className="field-row">
            <Field label={t("change.upgrade.size")} type="number" value={size} onChange={setSize} w="sm" mono />
            <Field label={t("change.upgrade.md5")} value={md5} onChange={setMd5} w="lg" mono />
          </div>
          <TextArea label={t("change.upgrade.verify")} value={verify} onChange={setVerify} rows={3} />
        </Advanced>
        <div className="actions">
          <RunButton primary kbd busy={r.busy} onClick={check} missing={[!outputs && t("need.upgradeOutputs"), !image && t("need.upgradeImage")]}>{t("change.upgrade.check")}</RunButton>
        </div>
      </Section>
      <Outcome r={r} empty={t("change.upgrade.empty")} />
    </>
  );
}

// Resultado de una verificación: vacío con la instrucción, o panel con el texto (o el error) del núcleo.
function Outcome({ r, empty }: { r: ReturnType<typeof useResult<{ text: string }>>; empty: string }) {
  const t = useT();
  if (!r.busy && !r.data && !r.error) return <EmptyState icon="info" title={t("change.empty.result")}>{empty}</EmptyState>;
  return (
    <ResultPanel title={t("common.output")} error={r.error} status={r.busy ? { tone: "info", label: t("change.running") } : undefined}>
      {r.data && <Terminal text={r.data.text} aria-label={t("common.output")} />}
    </ResultPanel>
  );
}

function Compliance({ core }: { core: CoreAPI }) {
  const t = useT();
  const [config, setConfig] = useState("");
  const [template, setTemplate] = useState("");
  const r = useResult<{ text: string }>();
  return (
    <>
      <Section title={t("change.sub.compliance")} description={t("change.compliance.hint")}>
        <TextArea label={t("change.compliance.config")} value={config} onChange={setConfig} rows={8} />
        <TextArea label={t("change.compliance.template")} value={template} onChange={setTemplate} rows={6} />
        <div className="actions">
          <RunButton primary kbd busy={r.busy} onClick={() => r.run(() => core.complianceCheck(config, template))} missing={[!config && t("need.config")]}>{t("change.compliance.eval")}</RunButton>
        </div>
      </Section>
      <Outcome r={r} empty={t("change.compliance.empty")} />
    </>
  );
}

// «Reporte» pide PRE y POST completos; si falta alguno, la fila lo dice (descripción accesible).
function ReportButton({ c, t, onClick }: { c: ChangeSummary; t: ReturnType<typeof useT>; onClick: () => void }) {
  const id = useId();
  const need = [c.preState !== "completed" && t("need.pre"), c.postState !== "completed" && t("need.post")].filter(Boolean).join(", ");
  return (
    <>
      <button className="sm" disabled={!!need} aria-describedby={need ? id : undefined} onClick={onClick} aria-label={t("change.reportOf", { name: c.name })}>{t("change.report")}</button>
      {need && <span id={id} className="sr">{t("need.list", { list: need })}</span>}
    </>
  );
}

export function ChangeView({ core }: { core: CoreAPI }) {
  const t = useT();
  const [sub, setSub] = useState<Sub>("prepost");
  useInbox("change-tab", tabInbox(subs, setSub));
  // La reversa retomada y las de la lista avisan por separado: si una termina, no apaga el aviso de la otra.
  const [activeLive, setActiveLive] = useState(false);
  const [activeList, setActiveList] = useState(false);
  const active = activeLive || activeList;
  const [liveErr, setLiveErr] = useState("");
  const [live, setLive] = useState(false); // una reversa viva iniciada aquí (se recargó la UI): se retoma sin esperar a que se pulse nada
  useEffect(() => {
    let alive = true;
    core.assistListRuns().then((rs) => { if (alive) setLive(rs.some((r) => r.active && assistOwner(r.runId) === "change")); }, () => {});
    return () => { alive = false; };
  }, [core]);
  return (
    <Page title={t("nav.change")} description={t("change.desc")}
      tabs={<Tabs label={t("change.tool")} value={sub} onChange={setSub} tabs={subs.map(([s, l]) => [s, t(l)] as [Sub, string])} />}>
      <TabPanels value={sub} render={(s) => s === "prepost" ? <PrePost core={core} active={sub === "prepost"} /> : s === "upgrade" ? <Upgrade core={core} /> : <Compliance core={core} />} />
      <AssistBanner active={active} />
      {liveErr && <Notice kind="error">{liveErr}</Notice>}
      {live && <AssistExecution core={core} plan={null} onStarted={() => {}} onActive={setActiveLive} onError={setLiveErr} />}
      <PendingRollbacks core={core} onActive={setActiveList} />
    </Page>
  );
}
