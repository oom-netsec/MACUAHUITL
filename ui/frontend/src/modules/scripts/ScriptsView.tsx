import { useEffect, useRef, useState } from "react";
import { RunButton } from "../../components/RunButton";
import { showHidden } from "../../lib/safeText";
import type { CoreAPI } from "../../lib/core";
import { cleanOnFail } from "../../lib/cleanOnFail";
import { ConfirmButton, Field, Notice, errorText } from "../../components/Field";
import { CopyButton } from "../../components/Data";
import { Icon } from "../../components/Icon";
import { Badge, EmptyState, Page, ResultPanel, Tabs } from "../../components/Page";
import { tabInbox, useInbox, useNav } from "../../app/activity";
import { useT } from "../../lib/i18n";
import type { Key } from "../../lib/i18n/es";
import { MAX_PINNED, type Collection, type ScriptDraft, type ScriptItem, type ScriptOrigin, type ScriptPlatform, type ScriptTech } from "./api";
import { CollectionMenu } from "./CollectionMenu";
import { CollectionsPanel } from "./CollectionsPanel";
import { PLATFORMS, ScriptForm, TECHS } from "./ScriptForm";
import { scriptsChanged, useScriptsVersion } from "./signal";
import { needsCopy, encodeInsert, isPinLimit, scriptText } from "./text";
import { useImportFlow } from "./useImportFlow";
import { tabs } from "./tabs";
import "./scripts.css";

// Bóveda de scripts: biblioteca de solo lectura más los del usuario. Nada se aplica a un equipo desde aquí (ADR 0007):
// «Enviar a la terminal» deja el texto en la sesión SSH activa sin Enter, y la persona decide si lo ejecuta.
export function ScriptsView({ core }: { core: CoreAPI }) {
  const t = useT();
  // Una plataforma o tecnología nueva del núcleo se muestra tal cual, sin la clave i18n cruda.
  const platName = (p: string) => ((PLATFORMS as string[]).includes(p) ? t(`scripts.plat.${p}` as Key) : p);
  const techName = (x: string) => ((TECHS as string[]).includes(x) ? t(`scripts.tech.${x}` as Key) : x);
  const go = useNav();
  const [origin, setOrigin] = useState<ScriptOrigin | "colecciones">("biblioteca");
  useInbox("scripts-tab", tabInbox(tabs, setOrigin));
  const [text, setText] = useState("");
  const [tech, setTech] = useState<ScriptTech | "">("");
  const [platform, setPlatform] = useState<ScriptPlatform | "">("");
  const [onlyFav, setOnlyFav] = useState(false);
  const [items, setItems] = useState<ScriptItem[] | null>(null);
  const [ver, setVer] = useState(0);
  const [selId, setSelId] = useState("");
  const searchBox = useRef<HTMLDivElement>(null);
  const focusSearch = () => searchBox.current?.querySelector("input")?.focus(); // para no dejar el foco en body si el control que lo tenía desaparece
  const detail = useRef<HTMLDivElement>(null);
  // En una sola columna (ventana angosta, ver scripts.css) el detalle queda debajo de la lista: se lleva a la vista al elegir.
  useEffect(() => { if (selId && window.matchMedia?.("(max-width: 1150px)").matches) detail.current?.scrollIntoView?.({ block: "start" }); }, [selId]);
  const [form, setForm] = useState<{ item?: ScriptItem } | null>(null);
  const back = useRef(""); // botón que abrió el formulario, para devolverle el foco al cerrarlo
  const [picked, setPicked] = useState<string[]>([]);
  const [cols, setCols] = useState<Collection[]>([]); // para el menú «Agregar a colección» de cada fila
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const seq = useRef(0);
  const sv = useScriptsVersion(); // otra pantalla (p. ej. Ajustes → Datos) cambió los scripts: volver a leer
  const reload = () => setVer((v) => v + 1);

  useEffect(() => {
    const n = ++seq.current; // solo cuenta la última consulta
    core.listScripts({ tech, platform, text, onlyFavorites: onlyFav }).then((l) => { if (n === seq.current) { setItems(l); setErr(""); } }, (e) => { if (n === seq.current) setErr(errorText(e)); });
  }, [core, tech, platform, text, onlyFav, ver, sv]);
  useEffect(() => { core.listCollections().then(setCols, () => setCols([])); }, [core, ver, sv]);

  const shown = (items ?? []).filter((s) => s.origin === origin); // en «colecciones» no se usa
  // La selección es solo de lo que se ve: al cambiar de pestaña o de filtro se quita lo demás (el contador es lo que se exporta).
  useEffect(() => {
    if (!items) return;
    const visible = new Set(items.filter((s) => s.origin === origin).map((s) => s.id));
    setPicked((p) => (p.every((id) => visible.has(id)) ? p : p.filter((id) => visible.has(id))));
  }, [items, origin]);
  useEffect(() => {
    if (form || !back.current) return;
    document.querySelector<HTMLElement>(`[data-back="${back.current}"]`)?.focus();
    back.current = "";
  }, [form]);
  const sel = shown.find((s) => s.id === selId);
  const filtered = text !== "" || tech !== "" || platform !== "" || onlyFav;
  const run = async (f: () => Promise<void>) => { setErr(""); setMsg(""); try { await f(); } catch (e) { setErr(errorText(e)); } };

  // El sexto fijado lo rechaza el núcleo con su motivo; se muestra en el idioma elegido.
  const togglePin = (s: ScriptItem) => run(async () => {
    try { await core.setScriptPinned(s.id, !s.pinned); } catch (e) {
      if (isPinLimit(e)) throw new Error(t("scripts.pin.max", { n: String(MAX_PINNED) }));
      throw e;
    }
    scriptsChanged(); reload();
  });
  const toggleCol = (s: ScriptItem, c: Collection, on: boolean) => run(async () => {
    const cur = (await core.getCollection(c.id)).scriptIds; // lista al día: otra pantalla pudo cambiarla
    await core.setCollectionScripts(c.id, on ? [...cur.filter((x) => x !== s.id), s.id] : cur.filter((x) => x !== s.id));
    scriptsChanged(); reload();
  });
  const toggleFav = (s: ScriptItem) => run(async () => { await core.setScriptFavorite(s.id, !s.favorite); if (onlyFav && s.favorite) focusSearch(); scriptsChanged(); reload(); });
  const duplicate = (s: ScriptItem) => run(async () => { const c = await core.duplicateScript(s.id); scriptsChanged(); setOrigin("usuario"); setSelId(c.id); reload(); });
  const remove = (s: ScriptItem) => run(async () => { await core.deleteScript(s.id); scriptsChanged(); setSelId(""); setPicked((p) => p.filter((x) => x !== s.id)); reload(); });
  const save = async (d: ScriptDraft) => {
    const s = await core.saveScript(d); // un error vuelve al formulario, que lo pone junto a su campo
    scriptsChanged(); setForm(null); setOrigin("usuario"); setSelId(s.id); reload();
  };
  const exportPicked = () => run(async () => {
    const path = await core.pickSavePath(t("scripts.exportName"));
    if (!path) return;
    const n = await cleanOnFail(core, path, core.exportScripts(picked, path, true)); // pickSavePath ya confirmó el reemplazo y dejó el archivo vacío
    setMsg(t("scripts.exported", { n, path }));
  });
  const imp = useImportFlow(core, "scripts", () => { scriptsChanged(); reload(); });

  if (form) {
    return (
      <Page title={form.item ? t("scripts.edit") : t("scripts.new")}>
        <ScriptForm initial={form.item} onSave={save} onCancel={() => setForm(null)} />
      </Page>
    );
  }

  return (
    <Page title={t("nav.scripts")} description={t("scripts.desc")}
      tabs={<Tabs label={t("scripts.origin")} value={origin} onChange={setOrigin} tabs={tabs.map(([s, k]) => [s, t(k)])} />}
      actions={origin === "colecciones" ? undefined : (
        <>
          <button type="button" className="primary" data-back="new" onClick={() => { back.current = "new"; setForm({}); }}><Icon name="plus" />{t("scripts.new")}</button>
          <button type="button" onClick={() => void imp.start()}><Icon name="upload" />{t("scripts.import")}</button>
          <RunButton quiet missing={[picked.length === 0 && t("need.pickScripts")]} onClick={exportPicked}><Icon name="download" />{t("scripts.export", { n: String(picked.length) })}</RunButton>
        </>
      )}>
      {origin === "colecciones" ? <CollectionsPanel core={core} onChanged={() => { scriptsChanged(); reload(); }} /> : <>
      {err && <Notice kind="error">{err}</Notice>}
      {msg && <Notice kind="ok">{msg}</Notice>}
      {imp.node}
      <div className="field-row">
        <div ref={searchBox}><Field label={t("scripts.search")} hint={t("scripts.searchHint")} value={text} onChange={setText} w="lg" /></div>
      </div>
      <div className="scr-chips">
        <div role="group" aria-label={t("scripts.tech")}>
          {TECHS.map((x) => <button key={x} type="button" className="scr-chip" aria-pressed={tech === x} onClick={() => setTech(tech === x ? "" : x)}>{techName(x)}</button>)}
        </div>
        <div role="group" aria-label={t("scripts.platform")}>
          {PLATFORMS.map((x) => <button key={x} type="button" className="scr-chip" aria-pressed={platform === x} onClick={() => setPlatform(platform === x ? "" : x)}>{platName(x)}</button>)}
        </div>
        <div role="group" aria-label={t("scripts.favFilter")}>
          <button type="button" className="scr-chip" aria-pressed={onlyFav} onClick={() => setOnlyFav(!onlyFav)}>{t("scripts.onlyFav")}</button>
        </div>
        {filtered && <button type="button" className="quiet sm" onClick={() => { setText(""); setTech(""); setPlatform(""); setOnlyFav(false); focusSearch(); }}>{t("scripts.clear")}</button>}
      </div>
      <div className="scr-layout">
        <div>
          {items && shown.length === 0 && <EmptyState icon="list" title={t("scripts.empty.title")}>{t(origin === "usuario" && !filtered ? "scripts.empty.mine" : "scripts.empty.filter")}</EmptyState>}
          {shown.length > 0 && (
            <ul className="scr-list" aria-label={t("scripts.list")}>
              {shown.map((s) => (
                <li key={s.id} className="scr-row" data-sel={s.id === selId}>
                  <input type="checkbox" aria-label={t("scripts.pick", { name: s.name })} checked={picked.includes(s.id)}
                    onChange={(e) => setPicked((p) => (e.target.checked ? [...p, s.id] : p.filter((x) => x !== s.id)))} />
                  <button type="button" className="quiet scr-name" onClick={() => setSelId(s.id)}><span className="ell">{s.name}</span></button>
                  <span className="scr-meta">
                    <Badge>{techName(s.tech)}</Badge>
                    <Badge>{platName(s.platform)}</Badge>
                    {s.readOnly && <Badge tone="ok">{t("scripts.readOnly")}</Badge>}
                  </span>
                  <span className="scr-acts">
                    {s.pinned && <span className="scr-ind scr-pin" role="img" aria-label={t("scripts.pinned")}><Icon name="pin" /></span>}
                    {s.favorite && <span className="scr-ind scr-star" role="img" aria-label={t("scripts.fav")}><Icon name="star" /></span>}
                    <CollectionMenu script={s} cols={cols} onToggle={(c, on) => void toggleCol(s, c, on)} onPin={() => void togglePin(s)} onFav={() => void toggleFav(s)} />
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div ref={detail}>
          {sel ? (
            <ResultPanel title={showHidden(sel.name)} pad
              actions={
                <>
                  {!needsCopy(sel) &&
                    <button type="button" className="sm" title={t("scripts.sendHint")} onClick={() => go("terminal", encodeInsert({ name: sel.name, text: scriptText(sel.commands), readOnly: sel.readOnly }), "terminal-insert")}><Icon name="terminal" />{t("scripts.send")}</button>}
                  {needsCopy(sel) && <CopyButton value={sel.commands.join("\n")} label={t("scripts.copyWhat", { name: sel.name })} text={t("scripts.copyCmds")} onError={(e) => setErr(errorText(e))} />}
                  <button type="button" className="sm" onClick={() => duplicate(sel)}>{t("scripts.dup")}</button>
                  {sel.origin === "usuario" && (
                    <>
                      <button type="button" className="sm" data-back="edit" onClick={() => { back.current = "edit"; setForm({ item: sel }); }}>{t("scripts.edit")}</button>
                      <ConfirmButton label={t("scripts.deleteName", { name: sel.name })} confirmLabel={t("scripts.deleteConfirm", { name: sel.name })} onConfirm={() => remove(sel)}>{t("scripts.delete")}</ConfirmButton>
                    </>
                  )}
                </>
              }>
              <div className="scr-meta">
                <Badge>{techName(sel.tech)}</Badge>
                <Badge>{platName(sel.platform)}</Badge>
                {sel.readOnly && <span title={t("scripts.readOnlyHint")}><Badge tone="ok">{t("scripts.readOnly")}</Badge></span>}
              </div>
              {needsCopy(sel) && <Notice kind="warn">{t("scripts.noSend")}</Notice>}
              {sel.description && <p>{sel.description}</p>}
              {sel.tags.length > 0 && <p className="scr-meta"><span className="hint">{t("scripts.tags")}</span>{sel.tags.map((x) => <Badge key={x}>{x}</Badge>)}</p>}
              <div className="scr-cmdhead"><strong>{t("scripts.commands")}</strong><CopyButton value={sel.commands.join("\n")} label={t("scripts.copyWhat", { name: sel.name })} onError={(e) => setErr(errorText(e))} /></div>
              <pre className="scr-cmds">{sel.commands.map((c, i) => <code key={i} className="scr-line">{c}</code>)}</pre>
              {sel.origin === "biblioteca" && <p className="hint">{t("scripts.libNote")}</p>}
            </ResultPanel>
          ) : (
            <p className="hint">{t("scripts.detail.none")}</p>
          )}
        </div>
      </div>
      </>}
    </Page>
  );
}
